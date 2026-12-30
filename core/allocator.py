"""Zero-risk official OAuth2 G4 auto-allocator with HTTP 412 triage & idempotent notebook_hash.

Strictly uses google-colab-cli official APIs (never browser clicking or anti-bot bypasses).
When colab_cli is installed in an isolated venv (e.g. uv tool or standalone app venv),
this module can run its allocation core inside that interpreter via JSON stdout, or fall
back cleanly to CLI subprocess calls (`colab --auth oauth2 new -s ... --gpu G4`).
"""
import datetime as dt
import inspect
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


class PersistenceError(OSError):
    """Raised when persisting pre-POST idempotency metadata fails; must abort POST fail-closed."""
    pass


_WIN_TRAMPOLINE_PY_RE = re.compile(rb'[A-Za-z]:\\[^\x00\r\n"\'<>|]{3,240}python(?:w)?\.exe', re.IGNORECASE)


def _find_uv_exe():
    """Locate `uv` executable across PATH and common Windows/POSIX user install locations."""
    uv = shutil.which('uv')
    if uv:
        return uv
    home = os.path.expanduser('~')
    cands = [
        os.path.join(home, '.local', 'bin', 'uv.exe' if os.name == 'nt' else 'uv'),
        os.path.join(home, '.cargo', 'bin', 'uv.exe' if os.name == 'nt' else 'uv'),
    ]
    if os.name == 'nt':
        local_app = os.environ.get('LOCALAPPDATA') or ''
        if local_app:
            cands.append(os.path.join(local_app, 'Programs', 'uv', 'uv.exe'))
            cands.append(os.path.join(local_app, 'uv', 'uv.exe'))
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def _query_uv_tool_dir(bin_dir=False):
    """Query `uv tool dir [--bin]` dynamically as a fallback for custom uv.toml / env layouts."""
    uv = _find_uv_exe()
    if not uv:
        return ''
    cmd = [uv, 'tool', 'dir', '--bin'] if bin_dir else [uv, 'tool', 'dir']
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=5,
            creationflags=_win_no_window_flags(),
        )
        if p.returncode == 0:
            line = (p.stdout or '').strip().splitlines()
            if line:
                return line[-1].strip()
    except Exception:
        pass
    return ''


def _extract_python_from_launcher(colab_exe):
    """Extract the embedded host Python path from a uv/pipx/pip launcher (.exe trampoline or POSIX shebang)."""
    if not colab_exe or not os.path.isfile(colab_exe):
        return None
    try:
        sz = os.path.getsize(colab_exe)
        if sz <= 0 or sz > 4 * 1024 * 1024:
            return None
        with open(colab_exe, 'rb') as f:
            data = f.read()
    except OSError:
        return None

    # POSIX script shebang: #!/path/to/python
    if data.startswith(b'#!'):
        first = data.split(b'\n', 1)[0][2:].strip().decode('utf-8', 'replace')
        if first:
            parts = first.split()
            if parts:
                cand = parts[0]
                if os.path.basename(cand) == 'env' and len(parts) >= 2:
                    cand = shutil.which(parts[1]) or ''
                if cand and os.path.isfile(cand):
                    return cand

    # Windows uv/pip/pipx trampoline .exe embeds target python.exe path in ASCII/UTF-8 bytes
    if os.name == 'nt' or colab_exe.lower().endswith('.exe'):
        hits = []
        for raw in _WIN_TRAMPOLINE_PY_RE.findall(data):
            p = raw.decode('utf-8', 'replace').strip()
            if p and p not in hits:
                hits.append(p)
        # Prefer console python.exe over pythonw.exe
        for p in hits:
            if p.lower().endswith('python.exe') and os.path.isfile(p):
                return p
        for p in hits:
            if os.path.isfile(p):
                return p
    return None


def _uv_and_pipx_tool_roots():
    """Return candidate directories hosting `google-colab-cli` isolated tool venvs across Windows & POSIX."""
    home = os.path.expanduser('~')
    roots = []
    env_uv_tools = (os.environ.get('UV_TOOL_DIR') or '').strip()
    if env_uv_tools:
        roots.append(os.path.join(env_uv_tools, 'google-colab-cli'))
    appdata = (os.environ.get('APPDATA') or '').strip()
    local_appdata = (os.environ.get('LOCALAPPDATA') or '').strip()
    if appdata:
        roots.append(os.path.join(appdata, 'uv', 'tools', 'google-colab-cli'))
    if local_appdata:
        roots.append(os.path.join(local_appdata, 'uv', 'tools', 'google-colab-cli'))
        roots.append(os.path.join(local_appdata, 'pipx', 'pipx', 'venvs', 'google-colab-cli'))
    roots.append(os.path.join(home, '.local', 'share', 'uv', 'tools', 'google-colab-cli'))
    pipx_home = (os.environ.get('PIPX_HOME') or '').strip()
    if pipx_home:
        roots.append(os.path.join(pipx_home, 'venvs', 'google-colab-cli'))
    roots.append(os.path.join(home, 'pipx', 'venvs', 'google-colab-cli'))
    roots.append(os.path.join(home, '.local', 'pipx', 'venvs', 'google-colab-cli'))
    return roots


def find_colab_exe():
    """Locate the `colab` CLI executable across PATH, uv/pipx default dirs, and dynamic `uv tool dir`."""
    exe = shutil.which('colab')
    if exe:
        return exe
    exe_name = 'colab.exe' if os.name == 'nt' else 'colab'
    home = os.path.expanduser('~')
    cands = []
    uv_bin = (os.environ.get('UV_TOOL_BIN_DIR') or '').strip()
    if uv_bin:
        cands.append(os.path.join(uv_bin, exe_name))
    pipx_bin = (os.environ.get('PIPX_BIN_DIR') or '').strip()
    if pipx_bin:
        cands.append(os.path.join(pipx_bin, exe_name))
    cands.append(os.path.join(home, '.local', 'bin', exe_name))
    for root in _uv_and_pipx_tool_roots():
        cands.append(os.path.join(root, 'Scripts' if os.name == 'nt' else 'bin', exe_name))
        cands.append(os.path.join(root, 'bin', 'colab'))
    for c in cands:
        if c and os.path.isfile(c):
            return c
    # Dynamic uv query fallback (handles custom uv.toml tool-dir / tool-bin-dir)
    for is_bin in (True, False):
        d = _query_uv_tool_dir(bin_dir=is_bin)
        if not d:
            continue
        p = os.path.join(d, exe_name) if is_bin else os.path.join(d, 'google-colab-cli', 'Scripts' if os.name == 'nt' else 'bin', exe_name)
        if os.path.isfile(p):
            return p
    return None


def find_colab_python(colab_exe=None):
    """Locate the Python interpreter hosting google-colab-cli, if distinct from sys.executable."""
    try:
        import colab_cli  # noqa: F401
        return sys.executable
    except ImportError:
        pass
    candidates = []
    env_py = (os.environ.get('LLM_COLAB_PYTHON') or '').strip()
    if env_py:
        candidates.append(env_py)
    colab_exe = colab_exe or find_colab_exe()
    if colab_exe and os.path.exists(colab_exe):
        embedded = _extract_python_from_launcher(colab_exe)
        if embedded:
            candidates.append(embedded)
        base_dir = os.path.dirname(os.path.abspath(colab_exe))
        candidates.extend([
            os.path.join(base_dir, 'python.exe'),
            os.path.join(base_dir, 'python'),
            os.path.join(os.path.dirname(base_dir), 'app', 'google-colab-cli', 'Scripts', 'python.exe'),
        ])
    for root in _uv_and_pipx_tool_roots():
        candidates.append(os.path.join(root, 'Scripts', 'python.exe'))
        candidates.append(os.path.join(root, 'bin', 'python'))
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    # Dynamic uv tool dir fallback (only invoked when static locations missed)
    uv_tdir = _query_uv_tool_dir(bin_dir=False)
    if uv_tdir:
        for sub in (('Scripts', 'python.exe'), ('bin', 'python')):
            cand = os.path.join(uv_tdir, 'google-colab-cli', *sub)
            if os.path.isfile(cand):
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


def _normalize_spec(variant='GPU', accelerator='G4', shape='STANDARD'):
    v = str(variant or 'GPU').strip().upper()
    if 'GPU' in v or v == '1':
        v = 'GPU'
    elif 'TPU' in v or v == '2':
        v = 'TPU'
    else:
        v = 'DEFAULT'
    acc = str(accelerator or 'G4').strip().upper() or 'NONE'
    sh = str(shape or 'STANDARD').strip().upper()
    sh = 'HIGH_RAM' if ('HIGH' in sh or sh == '1') else 'STANDARD'
    return {'variant': v, 'accelerator': acc, 'shape': sh}


def _canonical_runtime_id(rt_id):
    s = str(rt_id or '').strip().lstrip('/')
    if not s:
        return ''
    return s if s.startswith('runtimes/') else ('runtimes/' + s)


def is_nbh_record_pending(data):
    """Return True if a persisted nbh record represents an unsettled create/LRO allocation."""
    if not isinstance(data, dict):
        return False
    if str(data.get('op_name') or '').strip():
        return True
    if str(data.get('request_id') or '').strip():
        return True
    return str(data.get('state') or '').strip().lower() in ('pending_create', 'pending_lro')


def _write_nbh_file(nbh_file, session, u, op_name='', runtime_id='', request_id='', spec=None, state=None):
    u_uuid = uuid.UUID(str(u))
    op_str = str(op_name or '').strip()
    req_str = str(request_id or '').strip()
    rt_str = _canonical_runtime_id(runtime_id) if runtime_id else ''
    expected_rt = 'runtimes/r-%s' % u_uuid
    if rt_str and rt_str != expected_rt:
        raise PersistenceError('runtime_id %s inconsistent with nbh %s' % (rt_str, u_uuid))
    if req_str:
        try:
            req_str = str(uuid.UUID(req_str))
        except ValueError as exc:
            raise PersistenceError('invalid request_id UUID: %r' % (req_str,)) from exc
    if state is None:
        if op_str:
            state = 'pending_lro'
        elif req_str:
            state = 'pending_create'
        else:
            state = 'idle'
    parent = os.path.dirname(os.path.abspath(nbh_file))
    tmp = '%s.%d.tmp' % (nbh_file, os.getpid())
    payload = {
        'session': session,
        'nbh': str(u_uuid),
        'state': state,
        'updated_at': time.time(),
    }
    if op_str:
        payload['op_name'] = op_str
    if rt_str or op_str or req_str:
        payload['runtime_id'] = rt_str or expected_rt
    if req_str:
        payload['request_id'] = req_str
    if isinstance(spec, dict) and spec:
        payload['spec'] = _normalize_spec(
            spec.get('variant', 'GPU'),
            spec.get('accelerator', 'G4'),
            spec.get('shape', 'STANDARD'),
        )
    try:
        os.makedirs(parent, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(json.dumps(payload, ensure_ascii=False).encode('utf-8'))
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, nbh_file)
    except OSError as exc:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise PersistenceError('failed to persist nbh record to %s: %s' % (nbh_file, exc)) from exc


def _validate_existing_nbh_record(data, session, expected_spec=None):
    """Validate an on-disk allocator_nbh.json dict fail-closed.

    Returns None ONLY if the file is an idle record belonging to another session;
    raises AllocationError(code=12, safe_to_clear_nbh=False) on any corruption or pending conflict.
    """
    if not isinstance(data, dict):
        raise AllocationError('持久化申请记录格式损坏（非 JSON 对象），已停止申请以防重复开卡', code=12, safe_to_clear_nbh=False)
    pending = is_nbh_record_pending(data)
    rec_session = str(data.get('session') or '').strip()
    if rec_session != session:
        if pending:
            raise AllocationError(
                '持久化文件中存在会话 [%s] 的待定申请记录，拒绝覆盖（已停止申请）' % (rec_session or '?'),
                code=12,
                safe_to_clear_nbh=False,
            )
        return None
    raw_nbh = str(data.get('nbh') or '').strip()
    try:
        u = uuid.UUID(raw_nbh)
    except (ValueError, TypeError):
        raise AllocationError('持久化申请记录 nbh UUID 无效，已停止申请以防重复开卡', code=12, safe_to_clear_nbh=False)

    op_name = str(data.get('op_name') or '').strip()
    rt_id = _canonical_runtime_id(data.get('runtime_id') or '')
    req_id = str(data.get('request_id') or '').strip()
    rec_state = str(data.get('state') or '').strip().lower()
    expected_rt = 'runtimes/r-%s' % u
    if rt_id and rt_id != expected_rt:
        raise AllocationError(
            '持久化申请记录 runtimeId (%s) 与 nbh (%s) 不一致，已停止申请' % (rt_id, u),
            code=12,
            safe_to_clear_nbh=False,
        )
    if req_id:
        try:
            req_id = str(uuid.UUID(req_id))
        except (ValueError, TypeError):
            raise AllocationError('持久化申请记录 requestId UUID 无效，已停止申请', code=12, safe_to_clear_nbh=False)
    if rec_state == 'pending_lro' and not op_name:
        raise AllocationError('持久化申请记录标记 pending_lro 但缺少 op_name，已停止申请', code=12, safe_to_clear_nbh=False)
    if rec_state == 'pending_create' and not req_id:
        raise AllocationError('持久化申请记录标记 pending_create 但缺少 request_id，已停止申请', code=12, safe_to_clear_nbh=False)
    rec_spec = data.get('spec')
    if pending and isinstance(expected_spec, dict) and expected_spec and isinstance(rec_spec, dict) and rec_spec:
        norm_exp = _normalize_spec(expected_spec.get('variant'), expected_spec.get('accelerator'), expected_spec.get('shape'))
        norm_rec = _normalize_spec(rec_spec.get('variant'), rec_spec.get('accelerator'), rec_spec.get('shape'))
        if norm_rec != norm_exp:
            raise AllocationError(
                '待定申请记录规格 (%s/%s/%s) 与当前请求 (%s/%s/%s) 不一致，已停止申请' % (
                    norm_rec['variant'], norm_rec['accelerator'], norm_rec['shape'],
                    norm_exp['variant'], norm_exp['accelerator'], norm_exp['shape'],
                ),
                code=12,
                safe_to_clear_nbh=False,
            )
    return u, op_name, req_id, pending, data


def load_nbh_record(nbh_file, session, max_age_s=7200.0, clock_fn=time.time, expected_spec=None):
    """Load persisted (nbh_uuid, pending_op_name, pending_request_id) for `session`.

    Invariants:
    - Pending records (`op_name` or `request_id` non-empty, or `state` pending_*) NEVER expire by `max_age_s` TTL.
    - Corrupt/unreadable files or inconsistent `runtime_id` / UUID / `spec` fail closed (never silently overwritten).
    - Ordinary `idle` records expire after `max_age_s` and rotate cleanly.
    """
    if nbh_file and os.path.isfile(nbh_file):
        try:
            with open(nbh_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError, TypeError) as exc:
            raise AllocationError(
                '无法读取或解析持久化申请记录（已停止以防重复开卡）: %s' % exc,
                code=12,
                safe_to_clear_nbh=False,
            ) from exc

        validated = _validate_existing_nbh_record(data, session, expected_spec=expected_spec)
        if validated is not None:
            u, op_name, req_id, pending, raw_data = validated
            if pending:
                # Pending records NEVER expire via ordinary TTL and are returned verbatim without risky rewrite
                return u, op_name, req_id
            upd = raw_data.get('updated_at')
            try:
                expired = (
                    max_age_s is not None
                    and upd is not None
                    and (float(clock_fn()) - float(upd)) > float(max_age_s)
                )
            except (TypeError, ValueError):
                expired = False
            if not expired:
                try:
                    _write_nbh_file(nbh_file, session, u, spec=expected_spec, state='idle')
                except OSError:
                    pass
                return u, '', ''

    u = uuid.uuid4()
    if nbh_file:
        try:
            _write_nbh_file(nbh_file, session, u, spec=expected_spec, state='idle')
        except OSError as exc:
            raise AllocationError(
                '无法写入持久化申请记录（已中止申请）: %s' % exc,
                code=12,
                safe_to_clear_nbh=False,
            ) from exc
    return u, '', ''


def load_or_create_nbh(nbh_file, session, max_age_s=7200.0, clock_fn=time.time):
    """Return persisted notebook_hash UUID for `session` so retries in the same round reuse one ID.

    Automatically mints a fresh UUID if an idle record sat longer than `max_age_s`.
    Pending records (`op_name`/`request_id` present) never expire by TTL.
    """
    u, _, _ = load_nbh_record(nbh_file, session, max_age_s=max_age_s, clock_fn=clock_fn)
    return u


def rotate_nbh(nbh_file, session):
    """Mint and persist a fresh notebook_hash ONLY after an explicit downgrade unassign."""
    u = uuid.uuid4()
    if nbh_file:
        try:
            _write_nbh_file(nbh_file, session, u, state='idle')
        except OSError:
            pass
    return u


def _nbh_record_matches_runtime(data, runtime_name='', endpoint=''):
    """Return True ONLY when a persisted nbh record provably matches `runtime_name` or `endpoint`."""
    if not isinstance(data, dict):
        return False
    rec_rt = _canonical_runtime_id(data.get('runtime_id') or '')
    if not rec_rt:
        raw_nbh = str(data.get('nbh') or '').strip()
        if raw_nbh:
            rec_rt = 'runtimes/r-%s' % raw_nbh
    if not rec_rt:
        return False
    rec_short = rec_rt.replace('runtimes/', '', 1)
    cand_rt = _canonical_runtime_id(runtime_name) if runtime_name else ''
    cand_ep = str(endpoint or '').strip()
    cand_ep_rt = _canonical_runtime_id(cand_ep) if cand_ep else ''
    if cand_rt and cand_rt == rec_rt:
        return True
    if cand_ep and (cand_ep == rec_short or cand_ep_rt == rec_rt):
        return True
    return False


def clear_persisted_nbh(nbh_file_or_dir, allow_pending=False, matched_runtime_name='', matched_endpoint=''):
    """Remove persisted notebook_hash once a VM is confirmed stopped/adopted or terminal.

    When `allow_pending=False`:
      - Deletes `idle` records cleanly.
      - For `pending` records (`op_name`/`request_id` present), ONLY deletes when
        `_nbh_record_matches_runtime(data, matched_runtime_name, matched_endpoint)` proves
        the stopped/adopted runtime is that exact pending record; unrelated pending records
        and unreadable files are preserved fail-closed (returns False).
    """
    if not nbh_file_or_dir:
        return False
    path = os.path.join(nbh_file_or_dir, 'allocator_nbh.json') if os.path.isdir(nbh_file_or_dir) else nbh_file_or_dir
    if not os.path.isfile(path):
        return False
    if not allow_pending:
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return False
            if is_nbh_record_pending(data):
                if not _nbh_record_matches_runtime(data, runtime_name=matched_runtime_name, endpoint=matched_endpoint):
                    return False
        except (OSError, ValueError, TypeError):
            return False
    try:
        os.remove(path)
        return True
    except OSError:
        return False


def _build_public_assign_kwargs(assign_fn, base_kw, extra_kw):
    """Select compatible optional kwargs via signature inspection BEFORE calling assign().

    Never catches/retries runtime TypeError from inside assign() so an internal TypeError
    occurring after POST cannot trigger a duplicate POST or drop idempotency callbacks.
    """
    try:
        sig = inspect.signature(assign_fn)
    except (TypeError, ValueError):
        return dict(base_kw, **extra_kw)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(base_kw, **extra_kw)
    out = dict(base_kw)
    for k, v in extra_kw.items():
        if k in params:
            out[k] = v
    return out


def _is_confirmed_non_pending_failure(
    exc,
    active_op_name='',
    active_request_id='',
    had_prior_pending=False,
    use_public_api=False,
    status_code=None,
    is_too_many=False,
):
    """Single source of truth for whether an allocation error proves NO cloud create/LRO is pending.

    Returns True ONLY when:
      1) Public API LRO explicitly reached terminal error (`api_phase == 'lro_result'` and `lro_terminal == True`), OR
      2) Direct synchronous create rejection (`api_phase == 'create'`) with HTTP 400/401/403/404/412/429 (or 412 too-many)
         when there was NO prior pending record (`not had_prior_pending`) and NO `active_op_name`, OR
      3) Legacy non-Public-API path with no pending op/request and confirmed non-5xx rejection.

    All precheck/poll/replay/404/403/429/timeout/network/persistence failures return False (fail-closed!).
    """
    api_phase = str(getattr(exc, 'api_phase', '') or '')
    lro_terminal = bool(getattr(exc, 'lro_terminal', False))
    if api_phase == 'lro_result' and lro_terminal:
        return True
    if use_public_api:
        if active_op_name:
            return False
        if had_prior_pending:
            return False
        if api_phase == 'create' and (is_too_many or status_code in (400, 401, 403, 404, 412, 429)):
            return True
        return False
    if active_op_name or active_request_id:
        return False
    if is_too_many or status_code in (400, 401, 403, 429):
        return True
    return False


def inspect_cancel_state(
    state_obj,
    nbh_file='',
    baseline_endpoints=None,
    had_baseline=True,
    active_op_name='',
    active_request_id='',
    gpu='G4',
    using_public_api=None,
    log_fn=None,
):
    """Unified fail-closed, read-only post-cancel reconciliation for both in-process and Windows fallback paths.

    NEVER calls client.unassign(). Inspects persisted nbh_file REGARDLESS of whether Public API config
    is currently loaded; any unreadable record, unavailable Public API config while pending, uncertain
    GET operation, ALREADY_EXISTS (gRPC 6), pending request_id, or failed list_assignments fails closed
    (`safe_clear = False`).
    """
    log = log_fn or (lambda msg: None)
    tags = []
    file_op = ''
    file_req = ''
    file_pending = False
    nbh_unreadable = False

    if nbh_file and os.path.isfile(nbh_file):
        try:
            with open(nbh_file, 'r', encoding='utf-8') as f:
                rec = json.load(f)
            if not isinstance(rec, dict):
                nbh_unreadable = True
            else:
                file_op = str(rec.get('op_name') or '').strip()
                file_req = str(rec.get('request_id') or '').strip()
                file_pending = is_nbh_record_pending(rec)
        except Exception as exc:
            nbh_unreadable = True
            log('allocator warn: post-cancel nbh record unreadable (%r); failing closed' % exc)

    eff_op = str(active_op_name or '').strip() or file_op
    eff_req = str(active_request_id or '').strip() or file_req
    has_pending = bool(eff_op or eff_req or file_pending or nbh_unreadable)
    is_pub = (
        bool(getattr(state_obj.client, 'use_public_api', False))
        if using_public_api is None
        else bool(using_public_api)
    )

    lro_pending = False
    lro_confirmed_terminal = False
    if nbh_unreadable:
        lro_pending = True
        tags.append('INSPECT_NBH_UNREADABLE=1')
    elif has_pending:
        if not is_pub:
            lro_pending = True
            tags.append('INSPECT_PUB_UNAVAILABLE=1')
            log('allocator: pending Public API record exists but Public API client unavailable; preserving nbh')
        elif eff_op:
            cancel_fn = getattr(state_obj.client, 'cancel_operation', None)
            get_op_fn = getattr(state_obj.client, 'get_operation', None)
            if callable(cancel_fn):
                try:
                    cancel_fn(eff_op)
                except Exception:
                    pass
            if not callable(get_op_fn):
                lro_pending = True
                tags.append('INSPECT_LRO_PENDING=' + eff_op)
            else:
                try:
                    op_chk = get_op_fn(eff_op)
                    err_obj = op_chk.get('error') if isinstance(op_chk, dict) else None
                    if not isinstance(op_chk, dict) or not op_chk.get('done'):
                        lro_pending = True
                        tags.append('INSPECT_LRO_PENDING=' + eff_op)
                        log('allocator: Public API LRO %s still running after cancel; preserving nbh/requestId/op' % eff_op)
                    elif not isinstance(err_obj, dict) or not err_obj:
                        lro_pending = True
                        tags.append('INSPECT_LRO_PENDING=' + eff_op)
                        log('allocator: Public API LRO %s completed cleanly during cancel; preserving runtime for adoption' % eff_op)
                    elif int(err_obj.get('code') or 0) == 6:
                        lro_pending = True
                        tags.append('INSPECT_LRO_PENDING=' + eff_op)
                        log('allocator: Public API LRO %s reported ALREADY_EXISTS; preserving nbh' % eff_op)
                    else:
                        lro_confirmed_terminal = True
                except Exception as exc:
                    lro_pending = True
                    tags.append('INSPECT_LRO_PENDING=' + eff_op)
                    log('allocator warn: post-cancel LRO check failed (%r); preserving nbh/op' % exc)
        else:
            lro_pending = True
            tags.append('INSPECT_REQ_PENDING=' + (eff_req[:8] if eff_req else 'pending'))
            log('allocator: Public API POST requestId=%s was dispatched before op_name arrived; preserving nbh/requestId' % (eff_req[:8] or 'pending'))

    baseline_set = set(baseline_endpoints or ())
    try:
        cur_list = list(state_obj.client.list_assignments())
        found = [{'endpoint': getattr(a, 'endpoint', ''), 'accelerator': _acc_value(a)} for a in cur_list]
        new_eps = [x for x in found if (not had_baseline) or (x['endpoint'] not in baseline_set)]
        for x in new_eps:
            if x['accelerator'] == gpu:
                log('allocator: cancel preserved cloud %s (%s) without unassigning' % (gpu, x['endpoint']))
        safe_clear = (len(new_eps) == 0) and (not lro_pending)
        return {
            'safe_clear': safe_clear,
            'lro_pending': lro_pending,
            'lro_confirmed_terminal': lro_confirmed_terminal,
            'found': found,
            'new_eps': new_eps,
            'tags': tags,
        }
    except Exception as exc:
        log('allocator warn: post-cancel cloud check failed: %r' % exc)
        return {
            'safe_clear': False,
            'lro_pending': True,
            'lro_confirmed_terminal': lro_confirmed_terminal,
            'found': [],
            'new_eps': [],
            'tags': tags,
        }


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


_USER_PROJECT_DENIED_MSG = (
    'Colab Public API 配额项目无权访问 (HTTP 403 USER_PROJECT_DENIED) — '
    '常见于切换了 Google 账号或原 GCP 项目已停用。请在「密钥 → Google Colab CLI 账号授权」'
    '留空项目 ID 后点击「重新开通 Public API」为当前账号重新创建/绑定免费项目。'
)


def _is_user_project_denied(exc, status_code=None, snippet=''):
    code = status_code
    if code is None:
        code = getattr(exc, 'status_code', None) or getattr(getattr(exc, 'response', None), 'status_code', None)
    if code != 403:
        return False
    err_reason = str(getattr(exc, 'error_reason', '') or '').strip().upper()
    if err_reason == 'USER_PROJECT_DENIED':
        return True
    txt = (str(snippet or '') + ' ' + str(exc or '')).lower()
    return (
        'user_project_denied' in txt
        or 'serviceusage.services.use' in txt
        or 'permission to use project' in txt
    )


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
    try:
        local_sessions, assignments = state_obj.sync_sessions()
    except exc_request as exc:
        code = status_code_fn(exc) if status_code_fn else getattr(exc, 'status_code', None)
        if _is_user_project_denied(exc, status_code=code):
            raise AllocationError(_USER_PROJECT_DENIED_MSG, code=6, safe_to_clear_nbh=False)
        raise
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
    expected_spec = _normalize_spec(
        variant=getattr(variant_enum.GPU, 'name', getattr(variant_enum.GPU, 'value', 'GPU')),
        accelerator=gpu,
        shape=getattr(shape, 'name', getattr(shape, 'value', 'STANDARD')),
    )
    start_t = clock_fn()
    deadline = start_t + (0.0 if no_wait else max(0.0, float(queue_timeout_s)))
    attempt = 0
    consecutive_503 = 0
    if nbh_file:
        nbh, active_op_name, active_request_id = load_nbh_record(nbh_file, session, expected_spec=expected_spec)
    else:
        nbh, active_op_name, active_request_id = uuid.uuid4(), '', ''
    active_runtime_id = 'runtimes/r-%s' % nbh
    op_persist_failed = False
    nbh_history = []
    last_timeout_err = None

    def _persist_request_id(req_id, rt_name=''):
        """Persist requestId BEFORE POST; MUST propagate PersistenceError to abort POST."""
        nonlocal active_request_id, active_runtime_id
        cand_req = str(req_id or '').strip()
        cand_rt = str(rt_name or active_runtime_id)
        if nbh_file:
            try:
                _write_nbh_file(
                    nbh_file, session, nbh,
                    op_name=active_op_name,
                    runtime_id=cand_rt,
                    request_id=cand_req,
                    spec=expected_spec,
                    state=('pending_lro' if active_op_name else 'pending_create'),
                )
            except PersistenceError:
                raise
            except OSError as exc:
                raise PersistenceError('failed to persist requestId before POST: %s' % exc) from exc
        active_request_id = cand_req
        active_runtime_id = cand_rt

    def _persist_op(op_name, rt_name='', clear_req_id=False):
        """Record LRO op_name (or transition to idle when confirmed terminal).

        If writing op_name fails on disk after POST already succeeded, keep op_name in memory
        and mark op_persist_failed=True so the pre-persisted request_id on disk is NEVER cleared!
        """
        nonlocal active_op_name, active_request_id, active_runtime_id, op_persist_failed
        active_op_name = str(op_name or '').strip()
        if rt_name:
            active_runtime_id = str(rt_name)
        if clear_req_id:
            active_request_id = ''
        if nbh_file:
            try:
                _write_nbh_file(
                    nbh_file, session, nbh,
                    op_name=active_op_name,
                    runtime_id=(active_runtime_id if (active_op_name or active_request_id) else ''),
                    request_id=active_request_id,
                    spec=expected_spec,
                    state=('pending_lro' if active_op_name else ('pending_create' if active_request_id else 'idle')),
                )
                if not active_op_name and not active_request_id:
                    op_persist_failed = False
            except OSError as exc:
                op_persist_failed = True
                log('allocator warn: failed to persist LRO state (%r); preserving existing on-disk record fail-closed' % exc)

    def _on_resumed_lro_terminal(resumed_op, err_dict):
        log('allocator: resumed Public API LRO %s confirmed terminal error; transitioning record to idle' % resumed_op)
        _persist_op('', clear_req_id=True)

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
        verdict = inspect_cancel_state(
            state_obj,
            nbh_file=(nbh_file or ''),
            baseline_endpoints=baseline_endpoints,
            had_baseline=True,
            active_op_name=active_op_name,
            active_request_id=active_request_id,
            gpu=gpu,
            log_fn=log,
        )
        if verdict.get('lro_confirmed_terminal'):
            _persist_op('', clear_req_id=True)
        return bool(verdict.get('safe_clear', False) and not op_persist_failed)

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
                use_pub = bool(getattr(state_obj.client, 'use_public_api', False))
                had_prior_pending = bool(active_op_name or active_request_id)
                try:
                    assign_kw = {
                        'variant': variant_enum.GPU,
                        'accelerator': target_acc,
                        'shape': shape,
                    }
                    if use_pub:
                        extra_kw = {
                            'on_operation': _persist_op,
                            'on_request_id': _persist_request_id,
                            'on_lro_terminal': _on_resumed_lro_terminal,
                        }
                        if cancel_event is not None:
                            extra_kw['cancel_event'] = cancel_event
                        if active_request_id:
                            extra_kw['request_id'] = active_request_id
                        if active_op_name:
                            extra_kw['resume_op_name'] = active_op_name
                        call_kw = _build_public_assign_kwargs(state_obj.client.assign, assign_kw, extra_kw)
                        res = state_obj.client.assign(nbh, **call_kw)
                    else:
                        res = state_obj.client.assign(nbh, **assign_kw)
                    _persist_op('', clear_req_id=True)
                except PersistenceError as pers_exc:
                    # Pre-POST persistence failure (e.g. disk full / permission denied):
                    # POST was NEVER sent and the existing on-disk record was NOT overwritten.
                    raise AllocationError(
                        '无法持久化申请 ID（已中止申请以防重复开卡）: %s' % pers_exc,
                        code=12,
                        safe_to_clear_nbh=False,
                    )
                except InterruptedError as int_exc:
                    op_from_exc = getattr(int_exc, 'op_name', '')
                    if op_from_exc and not active_op_name:
                        _persist_op(op_from_exc, getattr(int_exc, 'runtime_id', ''))
                    safe_clear = _inspect_after_cancel()
                    raise AllocationError('allocation cancelled', code=130, safe_to_clear_nbh=safe_clear)
                except exc_too_many as tm_exc:
                    confirmed_terminal = _is_confirmed_non_pending_failure(
                        tm_exc,
                        active_op_name=active_op_name,
                        active_request_id=active_request_id,
                        had_prior_pending=had_prior_pending,
                        use_public_api=use_pub,
                        status_code=412,
                        is_too_many=True,
                    )
                    if confirmed_terminal:
                        _persist_op('', clear_req_id=True)
                    consecutive_503 = 0
                    try:
                        cur_list = state_obj.client.list_assignments()
                    except Exception:
                        cur_list = []
                        confirmed_terminal = False
                    blocking = [
                        a for a in cur_list
                        if getattr(getattr(a, 'variant', None), 'name', '') != 'DEFAULT'
                    ]
                    if blocking:
                        desc = ', '.join('%s(%s)' % (_acc_value(a), a.endpoint) for a in blocking)
                        raise AllocationError(
                            'account already has active GPU/TPU quota occupied (HTTP 412): %s' % desc,
                            code=4,
                            safe_to_clear_nbh=False,
                        )
                    safe_clear = bool(confirmed_terminal and not active_op_name and not active_request_id and not op_persist_failed)
                    delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile, now_ts=clock_fn())
                    err_obj = AllocationError(
                        'no %s free (HTTP 412 stockout) after %ds' % (gpu, int(clock_fn() - start_t)),
                        code=5,
                        safe_to_clear_nbh=safe_clear,
                    )
                    if _past_deadline(delay):
                        raise err_obj
                    last_timeout_err = err_obj
                    on_status('%s temporarily out of stock, keeping request id %s, retrying in %.0fs (attempt #%d)' % (gpu, nbh.hex[:8], delay, attempt))
                    log('allocator: %s 412 stockout (0 cloud leaks), preserving nbh=%s, retry in %.0fs' % (gpu, nbh.hex[:8], delay))
                    _sleep(delay)
                    continue
                except exc_request as exc:
                    code = status_code_fn(exc) if status_code_fn else getattr(exc, 'status_code', None)
                    err_reason = str(getattr(exc, 'error_reason', '') or '')
                    confirmed_terminal = _is_confirmed_non_pending_failure(
                        exc,
                        active_op_name=active_op_name,
                        active_request_id=active_request_id,
                        had_prior_pending=had_prior_pending,
                        use_public_api=use_pub,
                        status_code=code,
                        is_too_many=False,
                    )
                    if confirmed_terminal:
                        _persist_op('', clear_req_id=True)
                    snippet = _extract_error_snippet(exc)
                    reason_tag = (' [%s]' % err_reason) if (err_reason and err_reason not in snippet) else ''
                    note = (' | ' + snippet) if snippet else ''
                    if code in (400, 401, 403, 404, 412):
                        safe_clear = bool(confirmed_terminal and not active_op_name and not active_request_id and not op_persist_failed)
                        if code == 400 and confirmed_terminal:
                            msg = 'no entitlement or quota for %s (HTTP 400)%s%s' % (gpu, reason_tag, note)
                        elif _is_user_project_denied(exc, status_code=code, snippet=snippet):
                            msg = _USER_PROJECT_DENIED_MSG
                        elif code == 412:
                            msg = 'Colab API 配额或前提受拒 (HTTP 412)%s%s — 与显卡临时缺货不同，请检查配额/项目权限' % (reason_tag, note)
                        else:
                            msg = 'Colab API 请求或轮询受拒 (HTTP %s)%s%s — 请检查登录授权或「一键开通 Public API」' % (code, reason_tag, note)
                        raise AllocationError(msg, code=6, safe_to_clear_nbh=safe_clear)
                    if code in (429, 500, 502, 503, 504):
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
                            safe_clear = False
                            if confirmed_terminal and not active_op_name and not active_request_id and not op_persist_failed:
                                try:
                                    cur_list = state_obj.client.list_assignments()
                                    safe_clear = not any(a.endpoint not in baseline_endpoints for a in cur_list)
                                except Exception:
                                    safe_clear = False
                            raise AllocationError(
                                'Colab returned HTTP %s until timeout%s%s' % (code, reason_tag, note),
                                code=7,
                                safe_to_clear_nbh=safe_clear,
                            )
                        last_timeout_err = AllocationError(
                            'Colab returned HTTP %s until timeout%s%s' % (code, reason_tag, note),
                            code=7,
                            safe_to_clear_nbh=False,
                        )
                        on_status('Colab HTTP %s%s, keeping request id %s, retry in %.0fs' % (code, ' (rate limit)' if is_rl else '', nbh.hex[:8], delay))
                        log('allocator: HTTP %s%s, preserving nbh=%s, retry in %.0fs%s%s' % (code, ' rate-limited' if is_rl else '', nbh.hex[:8], delay, reason_tag, note))
                        _sleep(delay)
                        continue
                    else:
                        raise
                except (exc_timeout, exc_conn) as exc:
                    consecutive_503 = 0
                    delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile, now_ts=clock_fn())
                    err_obj = AllocationError('allocation network error after timeout: %s' % exc, code=8, safe_to_clear_nbh=False)
                    if _past_deadline(delay):
                        raise err_obj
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
        'import json, os, subprocess, sys, threading, time\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj\n'
        'from core.allocator import grab_with_client, AllocationError\n'
        'from core.colab_public_api import wrap_state_for_public_api\n'
        'colab_bin = %r\n'
        'sub_cancel = threading.Event()\n'
        'def _watch_cancel():\n'
        '    try:\n'
        '        for _ln in sys.stdin:\n'
        '            if "CANCEL" in _ln:\n'
        '                sub_cancel.set()\n'
        '                return\n'
        '        sub_cancel.set()\n'
        '    except Exception:\n'
        '        pass\n'
        'threading.Thread(target=_watch_cancel, daemon=True).start()\n'
        'def _emit(tag, msg):\n'
        '    print(tag + str(msg), flush=True)\n'
        'try:\n'
        '    _, _using_pub = wrap_state_for_public_api(state_obj, require_public_api=True, log_fn=lambda m: _emit("ALLOC_LOG=", m))\n'
        '    if _using_pub:\n'
        '        _emit("ALLOC_LOG=", "allocator: using Colab Public API (colaboratory.googleapis.com LRO, quota_project=" + str(getattr(state_obj.client, "quota_project", "")) + ")")\n'
        'except RuntimeError as _pub_err:\n'
        '    print("ALLOC_ERR=" + json.dumps({"message": str(_pub_err), "code": 6, "safe_to_clear_nbh": False}, ensure_ascii=False), flush=True)\n'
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
        '    res = grab_with_client(session=%r, state_obj=state_obj, gpu=%r, min_balance=%r, queue_timeout_s=%r, no_wait=%r, verify_vram_fn=verify_vram, cancel_event=sub_cancel, backoff_profile=%r, nbh_file=%r, log_fn=lambda m: _emit("ALLOC_LOG=", m), status_fn=lambda m: _emit("ALLOC_STATUS=", m))\n'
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
        stdin=subprocess.PIPE,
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
            # Cooperative Windows-safe cancel first: signal stdin so grab_with_client runs LRO cancel/inspection cleanly
            signalled = False
            p_stdin = getattr(proc, 'stdin', None)
            if p_stdin is not None:
                try:
                    p_stdin.write('CANCEL\n')
                    p_stdin.flush()
                    p_stdin.close()
                    signalled = True
                except OSError:
                    pass
            if signalled:
                grace_end = time.time() + 6.0
                while proc.poll() is None and time.time() < grace_end:
                    time.sleep(0.05)
            if proc.poll() is None:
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
    if getattr(proc, 'stdin', None):
        try:
            proc.stdin.close()
        except OSError:
            pass
    if proc.stdout:
        proc.stdout.close()
    if cancelled:
        # If subprocess already completed cooperative LRO-aware cancel inspection cleanly, honor its verdict directly
        if 'err' in result_box and result_box['err'].get('code') == 130:
            err = result_box['err']
            raise AllocationError(
                err.get('message', 'allocation cancelled'),
                code=130,
                safe_to_clear_nbh=bool(err.get('safe_to_clear_nbh', False)),
            )
        # Fallback read-only post-cancel inspection (shared fail-closed logic with in-process cancel!).
        # NEVER calls client.unassign() on cancel; inspects nbh_file REGARDLESS of Public API wrapper status.
        had_baseline = result_box.get('baseline') is not None
        known_baseline = list(result_box.get('baseline') or [])
        inspect_code = (
            'import json, os, sys\n'
            'sys.path.insert(0, %r)\n'
            'from colab_cli.common import state as state_obj\n'
            'from core.allocator import inspect_cancel_state\n'
            'from core.colab_public_api import wrap_state_for_public_api\n'
            'had_baseline = %r\n'
            'baseline = set(%r)\n'
            'nbh_path = %r\n'
            'try:\n'
            '    _, using_pub = wrap_state_for_public_api(state_obj, require_public_api=False)\n'
            '    verdict = inspect_cancel_state(\n'
            '        state_obj,\n'
            '        nbh_file=nbh_path,\n'
            '        baseline_endpoints=baseline,\n'
            '        had_baseline=had_baseline,\n'
            '        gpu=%r,\n'
            '        using_public_api=using_pub,\n'
            '    )\n'
            '    print("CANCEL_CLOUD=" + json.dumps(verdict.get("found") or []), flush=True)\n'
            '    for _t in (verdict.get("tags") or []):\n'
            '        if _t.startswith("INSPECT_LRO_PENDING=") or _t.startswith("INSPECT_REQ_PENDING=") or _t.startswith("INSPECT_PUB_UNAVAILABLE=") or _t.startswith("INSPECT_NBH_UNREADABLE="):\n'
            '            print(_t, flush=True)\n'
            '    try:\n'
            '        state_obj.store.remove(%r)\n'
            '    except Exception:\n'
            '        pass\n'
            '    if verdict.get("safe_clear"):\n'
            '        print("INSPECT_CLEAN=1", flush=True)\n'
            '    elif verdict.get("new_eps"):\n'
            '        print("INSPECT_PRESERVED=" + json.dumps(verdict["new_eps"]), flush=True)\n'
            'except Exception:\n'
            '    pass\n'
        ) % (repo_root, had_baseline, known_baseline, nbh_file or '', gpu, session)
        safe_clear = False
        try:
            sp = subprocess.run([colab_py, '-u', '-c', inspect_code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, env=sub_env, creationflags=_win_no_window_flags())
            inspect_out = (sp.stdout or b'').decode('utf-8', 'replace') if isinstance(sp.stdout, bytes) else str(sp.stdout or '')
            safe_clear = ('INSPECT_CLEAN=1' in inspect_out)
            for ln in inspect_out.splitlines():
                if ln.startswith('INSPECT_PRESERVED='):
                    log('allocator: cancel preserved cloud instances (not unassigned): %s' % ln[18:][:160])
                elif ln.startswith('INSPECT_LRO_PENDING='):
                    log('allocator: cancel preserved in-flight Public API LRO %s' % ln[20:][:120])
                elif ln.startswith('INSPECT_REQ_PENDING='):
                    log('allocator: cancel preserved dispatched Public API requestId %s' % ln[20:][:32])
                elif ln.startswith('INSPECT_PUB_UNAVAILABLE='):
                    log('allocator: cancel preserved pending nbh record because Public API client was unavailable')
                elif ln.startswith('INSPECT_NBH_UNREADABLE='):
                    log('allocator: cancel failed closed because persisted nbh record was unreadable')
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

    try:
        local_sessions, assignments = state_obj.sync_sessions()
    except Exception as exc:
        if _is_user_project_denied(exc):
            raise AllocationError(_USER_PROJECT_DENIED_MSG, code=6, safe_to_clear_nbh=False)
        raise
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

    rt_name = str(getattr(target, 'name', '') or '')
    cleared_nbh = clear_persisted_nbh(
        nbh_file,
        allow_pending=False,
        matched_runtime_name=rt_name,
        matched_endpoint=target.endpoint,
    )
    pending_nbh_preserved = bool(nbh_file and os.path.isfile(nbh_file) and not cleared_nbh)
    if pending_nbh_preserved:
        log('allocator: adopted external %s assignment %s (%s), preserved unrelated pending nbh record for reconciliation' % (gpu, target.endpoint, vram_info))
    else:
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
        'pending_nbh_preserved': pending_nbh_preserved,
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


def _cas_session_matches(cur, expected_endpoints=(), expected_runtime_name='', expected_urls=()):
    """Strict commit-time identity check used by CAS store update/remove helpers."""
    if cur is None:
        return False
    from core.colab_public_api import normalize_proxy_url
    exp_eps = {str(x).strip() for x in (expected_endpoints or ()) if str(x).strip()}
    exp_rt = str(expected_runtime_name or '').strip()
    exp_rt_short = exp_rt.replace('runtimes/', '', 1) if exp_rt.startswith('runtimes/') else exp_rt
    exp_urls = {normalize_proxy_url(x) for x in (expected_urls or ()) if normalize_proxy_url(x)}

    cur_ep = str(getattr(cur, 'endpoint', '') or '').strip()
    cur_rt = str(getattr(cur, 'runtime_name', '') or '').strip()
    cur_rt_short = cur_rt.replace('runtimes/', '', 1) if cur_rt.startswith('runtimes/') else cur_rt
    cur_url = normalize_proxy_url(getattr(cur, 'url', ''))

    if not (cur_ep or cur_rt or cur_url):
        return False
    if exp_eps and cur_ep and (cur_ep not in exp_eps) and (not exp_rt_short or cur_ep != exp_rt_short):
        return False
    if exp_rt and cur_rt and cur_rt != exp_rt:
        return False
    if exp_eps and cur_ep in exp_eps:
        return True
    if exp_rt and cur_rt == exp_rt:
        return True
    if exp_rt_short and (cur_ep == exp_rt_short or cur_rt_short == exp_rt_short):
        return True
    if exp_urls and cur_url and cur_url in exp_urls:
        return True
    return False


def _cas_store_update(
    store,
    sess_name,
    new_state,
    expected_endpoints=(),
    expected_runtime_name='',
    expected_urls=(),
    allow_create=True,
    apply_existing_fn=None,
):
    """Commit-time Compare-and-Set update for colab-cli StateStore (never locks across network calls).

    Uses real StateStore._lock_exclusive() + _load_raw()/_save_raw() when available so concurrent
    generations cannot overwrite a newer binding committed during a slow get_runtime()/list call.
    Returns (ok: bool, status: 'created'|'updated'|'mismatch'|'missing', err: str).
    """
    has_locked_io = (
        hasattr(store, '_lock_exclusive')
        and hasattr(store, '_load_raw')
        and hasattr(store, '_save_raw')
    )
    if has_locked_io:
        with store._lock_exclusive() as f:
            sessions = store._load_raw(f)
            cur = sessions.get(sess_name)
            if cur is None:
                if not allow_create:
                    return False, 'missing', 'local session absent at commit time'
                sessions[sess_name] = new_state
                store._save_raw(f, sessions)
                return True, 'created', ''
            if not _cas_session_matches(cur, expected_endpoints, expected_runtime_name, expected_urls):
                return False, 'mismatch', 'local session alias changed to %r during refresh' % (getattr(cur, 'endpoint', ''),)
            if apply_existing_fn is not None:
                apply_existing_fn(cur)
                sessions[sess_name] = cur
            else:
                sessions[sess_name] = new_state
            store._save_raw(f, sessions)
            return True, 'updated', ''

    cur = store.get(sess_name)
    if cur is None:
        if not allow_create:
            return False, 'missing', 'local session absent at commit time'
        store.add(new_state)
        return True, 'created', ''
    if not _cas_session_matches(cur, expected_endpoints, expected_runtime_name, expected_urls):
        return False, 'mismatch', 'local session alias changed to %r during refresh' % (getattr(cur, 'endpoint', ''),)
    if apply_existing_fn is not None:
        apply_existing_fn(cur)
        store.add(cur)
    else:
        store.add(new_state)
    return True, 'updated', ''


def _cas_store_remove(store, sess_name, expected_endpoints=(), expected_runtime_name='', expected_urls=()):
    """Commit-time Compare-and-Set remove for colab-cli StateStore (never deletes a newer binding B)."""
    has_locked_io = (
        hasattr(store, '_lock_exclusive')
        and hasattr(store, '_load_raw')
        and hasattr(store, '_save_raw')
    )
    if has_locked_io:
        with store._lock_exclusive() as f:
            sessions = store._load_raw(f)
            cur = sessions.get(sess_name)
            if cur is None:
                return True, 'already_absent', ''
            if not _cas_session_matches(cur, expected_endpoints, expected_runtime_name, expected_urls):
                return False, 'mismatch', 'local session alias changed to %r during unassign' % (getattr(cur, 'endpoint', ''),)
            del sessions[sess_name]
            store._save_raw(f, sessions)
            return True, 'removed', ''

    cur = store.get(sess_name)
    if cur is None:
        return True, 'already_absent', ''
    if not _cas_session_matches(cur, expected_endpoints, expected_runtime_name, expected_urls):
        return False, 'mismatch', 'local session alias changed to %r during unassign' % (getattr(cur, 'endpoint', ''),)
    store.remove(sess_name)
    return True, 'removed', ''


def run_list_runtimes_subprocess(
    colab_py,
    session_name='llm',
    timeout=30,
    expected_endpoint='',
    expected_runtime_name='',
    restore_if_missing=False,
    refresh_token=False,
):
    """List active cloud runtimes via Public API first (fallback legacy), refreshing local proxy token.

    Strictly separates cloud runtime presence (`cloud_alive`) from local StateStore restoration
    (`restored` / `restore_error`) and validates expected runtime identity (`identity_mismatch`).

    Returns dict:
      {'ok': bool, 'via_public_api': bool, 'cloud_alive': bool, 'session_alive': bool,
       'restored': bool, 'restore_error': str, 'identity_mismatch': bool,
       'matched_endpoint': str, 'matched_runtime_name': str, 'orphans': list[dict],
       'assignments': list[dict], 'error': str}
    """
    if not colab_py:
        return {'ok': False, 'error': 'colab python not found'}
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import json, sys\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj, _apply_proxy_info\n'
        'from colab_cli.state import SessionState\n'
        'from core.allocator import _acc_value, _cas_store_update\n'
        'from core.colab_public_api import wrap_state_for_public_api, normalize_proxy_url\n'
        'sess_name = %r\n'
        'exp_ep = str(%r or "").strip()\n'
        'exp_rt = str(%r or "").strip()\n'
        'exp_rt_short = exp_rt.replace("runtimes/", "", 1) if exp_rt.startswith("runtimes/") else exp_rt\n'
        'restore_missing = bool(%r)\n'
        'force_refresh = bool(%r)\n'
        'has_expected = bool(exp_ep or exp_rt or exp_rt_short)\n'
        'try:\n'
        '    _, via_pub = wrap_state_for_public_api(state_obj, require_public_api=False)\n'
        '    local_s = state_obj.store.list()\n'
        '    assignments = list(state_obj.client.list_assignments())\n'
        '    by_ep = {getattr(s, "endpoint", ""): (n, s) for n, s in local_s.items() if getattr(s, "endpoint", "")}\n'
        '    by_url = {normalize_proxy_url(getattr(s, "url", "")): (n, s) for n, s in local_s.items() if normalize_proxy_url(getattr(s, "url", ""))}\n'
        '    live_eps = {str(getattr(a, "endpoint", "") or "") for a in assignments if str(getattr(a, "endpoint", "") or "")}\n'
        '    out_items = []\n'
        '    orphans = []\n'
        '    matched_ep = ""\n'
        '    matched_rt = ""\n'
        '    cloud_alive = False\n'
        '    sess_alive = False\n'
        '    restored = False\n'
        '    restore_error = ""\n'
        '    identity_mismatch = False\n'
        '    for a in assignments:\n'
        '        ep = str(getattr(a, "endpoint", "") or "")\n'
        '        rt_name = str(getattr(a, "name", "") or "")\n'
        '        rt_short = rt_name.replace("runtimes/", "", 1) if rt_name.startswith("runtimes/") else rt_name\n'
        '        acc = _acc_value(a)\n'
        '        raw_v = getattr(a, "variant", None)\n'
        '        var_s = str(getattr(raw_v, "name", raw_v) or "GPU").upper()\n'
        '        raw_sh = getattr(a, "machine_shape", None)\n'
        '        sh_s = str(getattr(raw_sh, "name", raw_sh) or "STANDARD")\n'
        '        rpi = getattr(a, "runtime_proxy_info", None)\n'
        '        a_url = normalize_proxy_url(getattr(rpi, "url", "") if rpi else "")\n'
        '        hit = by_ep.get(ep) or (by_url.get(a_url) if a_url else None)\n'
        '        local_name = hit[0] if hit else "?"\n'
        '        matches_expected = (\n'
        '            (exp_ep and ep and ep == exp_ep)\n'
        '            or (exp_rt and rt_name and rt_name == exp_rt)\n'
        '            or (exp_rt_short and rt_short and rt_short == exp_rt_short)\n'
        '        )\n'
        '        if has_expected:\n'
        '            is_target = bool(matches_expected)\n'
        '            if (not is_target) and hit and hit[0] == sess_name:\n'
        '                identity_mismatch = True\n'
        '        else:\n'
        '            is_target = bool(hit and hit[0] == sess_name)\n'
        '        need_rt_refresh = bool(\n'
        '            via_pub and rt_name and hasattr(state_obj.client, "get_runtime")\n'
        '            and ((is_target and force_refresh) or rpi is None or getattr(rpi, "token_expires_in_seconds", 3600) <= 900)\n'
        '        )\n'
        '        if need_rt_refresh:\n'
        '            try:\n'
        '                fresh = state_obj.client.get_runtime(rt_name)\n'
        '                if fresh is not None and getattr(fresh, "runtime_proxy_info", None) is not None:\n'
        '                    rpi = fresh.runtime_proxy_info\n'
        '            except Exception:\n'
        '                pass\n'
        '        if is_target:\n'
        '            # Cloud presence is authoritative even if local store write fails.\n'
        '            cloud_alive = True\n'
        '            sess_alive = True\n'
        '            matched_ep = ep\n'
        '            matched_rt = rt_name\n'
        '            if rpi is not None and ((hit and hit[0] == sess_name) or restore_missing):\n'
        '                def _apply_cur(cur_s):\n'
        '                    _apply_proxy_info(cur_s, rpi)\n'
        '                    if ep and (not getattr(cur_s, "endpoint", "") or ep.startswith("m-s-")):\n'
        '                        cur_s.endpoint = ep\n'
        '                s_new = SessionState(\n'
        '                    name=sess_name,\n'
        '                    token=str(getattr(rpi, "token", "") or ""),\n'
        '                    url=str(getattr(rpi, "url", "") or ""),\n'
        '                    endpoint=ep or rt_short,\n'
        '                    token_expires_at=rpi.expires_at() if hasattr(rpi, "expires_at") else None,\n'
        '                    variant=var_s,\n'
        '                    accelerator=acc or "GPU",\n'
        '                    machine_shape=sh_s,\n'
        '                )\n'
        '                exp_ep_set = [x for x in (ep, rt_short, exp_ep) if x]\n'
        '                exp_url_set = [a_url] if a_url else []\n'
        '                try:\n'
        '                    cas_ok, cas_st, cas_err = _cas_store_update(\n'
        '                        state_obj.store,\n'
        '                        sess_name,\n'
        '                        s_new,\n'
        '                        expected_endpoints=exp_ep_set,\n'
        '                        expected_runtime_name=rt_name or exp_rt,\n'
        '                        expected_urls=exp_url_set,\n'
        '                        allow_create=bool(restore_missing),\n'
        '                        apply_existing_fn=_apply_cur,\n'
        '                    )\n'
        '                    if cas_ok and cas_st == "created":\n'
        '                        local_s[sess_name] = s_new\n'
        '                        local_name = sess_name\n'
        '                        restored = True\n'
        '                    elif cas_st == "mismatch":\n'
        '                        identity_mismatch = True\n'
        '                        restore_error = cas_err\n'
        '                except Exception as se:\n'
        '                    restore_error = str(se)\n'
        '            out_items.append({"name": local_name, "endpoint": ep, "runtime_name": rt_name, "accelerator": acc})\n'
        '            continue\n'
        '        if hit and hit[0] != sess_name and rpi is not None:\n'
        '            def _apply_other(cur_s):\n'
        '                _apply_proxy_info(cur_s, rpi)\n'
        '                if ep and (not getattr(cur_s, "endpoint", "") or ep.startswith("m-s-")):\n'
        '                    cur_s.endpoint = ep\n'
        '            try:\n'
        '                _cas_store_update(\n'
        '                    state_obj.store,\n'
        '                    hit[0],\n'
        '                    hit[1],\n'
        '                    expected_endpoints=[x for x in (ep, rt_short) if x],\n'
        '                    expected_runtime_name=rt_name,\n'
        '                    expected_urls=[a_url] if a_url else [],\n'
        '                    allow_create=False,\n'
        '                    apply_existing_fn=_apply_other,\n'
        '                )\n'
        '            except Exception:\n'
        '                pass\n'
        '        label_ep = ep or rt_name\n'
        '        disp = f"{acc} ({label_ep})" if acc and label_ep else (label_ep or acc or local_name)\n'
        '        orphans.append({\n'
        '            "name": local_name,\n'
        '            "endpoint": ep or rt_name,\n'
        '            "runtime_name": rt_name,\n'
        '            "accelerator": acc,\n'
        '            "shape": sh_s,\n'
        '            "variant": var_s,\n'
        '            "adoptable": acc == "G4",\n'
        '            "display": disp,\n'
        '            "raw": f"[{local_name}] {label_ep} | Hardware: {acc} | Shape: {sh_s}",\n'
        '            "orphan": local_name == "?",\n'
        '        })\n'
        '        out_items.append({"name": local_name, "endpoint": ep, "runtime_name": rt_name, "accelerator": acc})\n'
        '    print("RUNTIMES_JSON=" + json.dumps({"ok": True, "via_public_api": via_pub, "cloud_alive": cloud_alive, "session_alive": sess_alive, "restored": restored, "restore_error": restore_error, "identity_mismatch": identity_mismatch, "matched_endpoint": matched_ep, "matched_runtime_name": matched_rt, "orphans": orphans, "assignments": out_items}, ensure_ascii=False), flush=True)\n'
        'except Exception as exc:\n'
        '    print("RUNTIMES_JSON=" + json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), flush=True)\n'
    ) % (
        repo_root,
        str(session_name or 'llm'),
        str(expected_endpoint or ''),
        str(expected_runtime_name or ''),
        bool(restore_if_missing),
        bool(refresh_token),
    )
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


def run_exec_public_api_subprocess(
    colab_py,
    session_name,
    code,
    exec_timeout=120,
    proc_timeout=140,
    expected_endpoint='',
    expected_runtime_name='',
    allow_auth_retry=False,
):
    """Execute Python code on the remote Colab kernel with PublicApiClient wrapped into colab_cli.

    Catches SystemExit, typer.Exit (RuntimeError in colab-cli 0.8.1), and click.exceptions.Exit.
    Never auto-replays commands whose execution may already have started; retries ONLY when
    `allow_auth_retry=True` AND a confirmed pre-execution auth/session error occurred.
    Returns `(returncode, combined_output)`.
    """
    if not colab_py:
        return 1, 'colab python not found'
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import datetime, io, sys\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj, _apply_proxy_info\n'
        'from colab_cli.state import SessionState\n'
        'from colab_cli.commands.execution import exec_command\n'
        'from core.allocator import _acc_value, _cas_store_update\n'
        'from core.colab_public_api import wrap_state_for_public_api, normalize_proxy_url\n'
        '_exit_types = [SystemExit]\n'
        'try:\n'
        '    import typer as _typer\n'
        '    if hasattr(_typer, "Exit"): _exit_types.append(_typer.Exit)\n'
        'except Exception:\n'
        '    pass\n'
        'try:\n'
        '    import click.exceptions as _ce\n'
        '    if hasattr(_ce, "Exit"): _exit_types.append(_ce.Exit)\n'
        'except Exception:\n'
        '    pass\n'
        '_EXIT_EXCS = tuple(_exit_types)\n'
        'def _extract_exit_code(exc):\n'
        '    raw = getattr(exc, "exit_code", getattr(exc, "code", 1))\n'
        '    if raw is None: return 0\n'
        '    return int(raw) if isinstance(raw, int) else 1\n'
        'class _Tee:\n'
        '    def __init__(self, real, buf):\n'
        '        self._real, self._buf = real, buf\n'
        '    def write(self, s):\n'
        '        self._buf.write(s)\n'
        '        return self._real.write(s)\n'
        '    def flush(self):\n'
        '        self._buf.flush()\n'
        '        return self._real.flush()\n'
        '    def __getattr__(self, name):\n'
        '        return getattr(self._real, name)\n'
        'sess_name = %r\n'
        'exec_to = float(%r)\n'
        'exp_ep = str(%r or "").strip()\n'
        'exp_rt = str(%r or "").strip()\n'
        'exp_rt_short = exp_rt.replace("runtimes/", "", 1) if exp_rt.startswith("runtimes/") else exp_rt\n'
        'allow_retry = bool(%r)\n'
        'has_expected = bool(exp_ep or exp_rt or exp_rt_short)\n'
        'code_text = sys.stdin.read()\n'
        '_, via_pub = wrap_state_for_public_api(state_obj, require_public_api=False)\n'
        'resolved_eps = set()\n'
        'def _sess_matches_expected(s_obj):\n'
        '    if s_obj is None:\n'
        '        return False\n'
        '    if not has_expected:\n'
        '        return True\n'
        '    sep = str(getattr(s_obj, "endpoint", "") or "").strip()\n'
        '    srt = str(getattr(s_obj, "runtime_name", "") or "").strip()\n'
        '    srt_short = srt.replace("runtimes/", "", 1) if srt.startswith("runtimes/") else srt\n'
        '    if not (sep or srt):\n'
        '        return False\n'
        '    if sep and sep in resolved_eps:\n'
        '        if exp_rt and srt and srt != exp_rt:\n'
        '            return False\n'
        '        return True\n'
        '    if exp_ep and sep and sep != exp_ep and not (exp_rt_short and sep == exp_rt_short):\n'
        '        return False\n'
        '    if exp_rt and srt and srt != exp_rt:\n'
        '        return False\n'
        '    return bool(\n'
        '        (exp_ep and sep and sep == exp_ep)\n'
        '        or (exp_rt and srt and srt == exp_rt)\n'
        '        or (exp_rt_short and (sep == exp_rt_short or srt_short == exp_rt_short))\n'
        '    )\n'
        'def _refresh_or_restore(force=False):\n'
        '    s_cur = state_obj.store.get(sess_name)\n'
        '    cur_ep = str(getattr(s_cur, "endpoint", "") or "").strip() if s_cur else ""\n'
        '    cur_rt = str(getattr(s_cur, "runtime_name", "") or "").strip() if s_cur else ""\n'
        '    id_ok = _sess_matches_expected(s_cur)\n'
        '    # Fail closed immediately on explicit endpoint/runtime_name mismatch; only defer to cloud lookup when\n'
        '    # caller provided runtime_name-only and SessionState holds an opaque endpoint without .runtime_name.\n'
        '    rt_only_verify = bool(s_cur is not None and (not id_ok) and (not exp_ep) and exp_rt and (not cur_rt) and cur_ep)\n'
        '    if s_cur is not None and has_expected and (not id_ok) and (not rt_only_verify):\n'
        '        return False, f"local alias {sess_name!r} bound to {cur_ep!r}, expected {exp_ep or exp_rt!r}"\n'
        '    now_u = datetime.datetime.now(datetime.timezone.utc)\n'
        '    rem_s = None\n'
        '    if s_cur is not None and getattr(s_cur, "token_expires_at", None):\n'
        '        try:\n'
        '            rem_s = (s_cur.token_expires_at - now_u).total_seconds()\n'
        '        except Exception:\n'
        '            rem_s = None\n'
        '    need = force or rt_only_verify or (s_cur is None) or (rem_s is None) or (rem_s <= 600.0)\n'
        '    if not need:\n'
        '        return True, ""\n'
        '    try:\n'
        '        items = list(state_obj.client.list_assignments())\n'
        '    except Exception as exc:\n'
        '        if s_cur is not None and id_ok and (not force) and (rem_s is not None) and rem_s > 0.0:\n'
        '            return True, ""\n'
        '        return False, f"list_assignments failed: {exc}"\n'
        '    cur_url = normalize_proxy_url(getattr(s_cur, "url", "") if (s_cur and id_ok) else "")\n'
        '    matched_items = []\n'
        '    for a in items:\n'
        '        ep = str(getattr(a, "endpoint", "") or "").strip()\n'
        '        rt_name = str(getattr(a, "name", "") or "").strip()\n'
        '        rt_short = rt_name.replace("runtimes/", "", 1) if rt_name.startswith("runtimes/") else rt_name\n'
        '        rpi = getattr(a, "runtime_proxy_info", None)\n'
        '        a_url = normalize_proxy_url(getattr(rpi, "url", "") if rpi else "")\n'
        '        if has_expected:\n'
        '            any_m = (\n'
        '                (exp_ep and ep == exp_ep)\n'
        '                or (exp_rt and rt_name == exp_rt)\n'
        '                or (exp_rt_short and rt_short == exp_rt_short)\n'
        '            )\n'
        '            ep_conflict = bool(exp_ep and ep and ep != exp_ep and exp_ep != rt_short)\n'
        '            rt_conflict = bool(exp_rt and rt_name and rt_name != exp_rt)\n'
        '            matched = bool(any_m and not ep_conflict and not rt_conflict)\n'
        '        else:\n'
        '            matched = bool((cur_ep and ep == cur_ep) or (cur_url and a_url and a_url == cur_url))\n'
        '        if matched:\n'
        '            matched_items.append((a, ep, rt_name, rt_short, rpi))\n'
        '    if len(matched_items) == 0:\n'
        '        return False, "expected runtime not found in cloud assignments"\n'
        '    if len(matched_items) > 1:\n'
        '        return False, "ambiguous cloud runtime match for expected identity"\n'
        '    a, ep, rt_name, rt_short, rpi = matched_items[0]\n'
        '    if rt_only_verify:\n'
        '        if cur_ep != ep and cur_ep != rt_short:\n'
        '            return False, f"local alias {sess_name!r} bound to {cur_ep!r}, runtime {rt_name!r} has endpoint {ep!r}"\n'
        '        id_ok = True\n'
        '    if ep:\n'
        '        resolved_eps.add(ep)\n'
        '    if rt_short:\n'
        '        resolved_eps.add(rt_short)\n'
        '    if rpi is None:\n'
        '        return False, "matched runtime missing proxy info"\n'
        '    if via_pub and rt_name and hasattr(state_obj.client, "get_runtime") and (force or getattr(rpi, "token_expires_in_seconds", 3600) <= 900):\n'
        '        try:\n'
        '            fresh = state_obj.client.get_runtime(rt_name)\n'
        '            if fresh is not None and getattr(fresh, "runtime_proxy_info", None) is not None:\n'
        '                rpi = fresh.runtime_proxy_info\n'
        '        except Exception as exc:\n'
        '            if force:\n'
        '                return False, f"get_runtime failed: {exc}"\n'
        '    try:\n'
        '        raw_v = getattr(a, "variant", None)\n'
        '        var_s = str(getattr(raw_v, "name", raw_v) or "GPU").upper()\n'
        '        raw_sh = getattr(a, "machine_shape", None)\n'
        '        sh_s = str(getattr(raw_sh, "name", raw_sh) or "STANDARD")\n'
        '        s_new = SessionState(\n'
        '            name=sess_name,\n'
        '            token=str(getattr(rpi, "token", "") or ""),\n'
        '            url=str(getattr(rpi, "url", "") or ""),\n'
        '            endpoint=ep or rt_short,\n'
        '            token_expires_at=rpi.expires_at() if hasattr(rpi, "expires_at") else None,\n'
        '            variant=var_s,\n'
        '            accelerator=_acc_value(a) or "GPU",\n'
        '            machine_shape=sh_s,\n'
        '        )\n'
        '        a_url_commit = normalize_proxy_url(getattr(rpi, "url", ""))\n'
        '        cas_ok, cas_st, cas_err = _cas_store_update(\n'
        '            state_obj.store,\n'
        '            sess_name,\n'
        '            s_new,\n'
        '            expected_endpoints=[x for x in (ep, rt_short, exp_ep, cur_ep) if x],\n'
        '            expected_runtime_name=rt_name or exp_rt,\n'
        '            expected_urls=[x for x in (a_url_commit, cur_url) if x],\n'
        '            allow_create=True,\n'
        '            apply_existing_fn=lambda cur_s: _apply_proxy_info(cur_s, rpi),\n'
        '        )\n'
        '        if not cas_ok:\n'
        '            return False, cas_err or f"cas store commit rejected ({cas_st})"\n'
        '    except Exception as se:\n'
        '        return False, f"local store update failed: {se}"\n'
        '    if not _sess_matches_expected(state_obj.store.get(sess_name)):\n'
        '        return False, "post-restore session identity mismatch"\n'
        '    return True, ""\n'
        'ok_ref, ref_err = _refresh_or_restore(force=False)\n'
        'if not ok_ref or not _sess_matches_expected(state_obj.store.get(sess_name)):\n'
        '    print("[colab-guard] refusing exec: " + (ref_err or "session identity mismatch"), flush=True)\n'
        '    sys.exit(2)\n'
        'real_stdout = sys.stdout\n'
        'for attempt in range(2):\n'
        '    s_before = state_obj.store.get(sess_name)\n'
        '    if not _sess_matches_expected(s_before):\n'
        '        print("[colab-guard] refusing exec: session identity changed before execution", flush=True)\n'
        '        sys.exit(2)\n'
        '    prev_last_exec = getattr(s_before, "last_execution", None) if s_before is not None else None\n'
        '    sys.stdin = io.StringIO(code_text)\n'
        '    attempt_buf = io.StringIO()\n'
        '    sys.stdout = _Tee(real_stdout, attempt_buf)\n'
        '    try:\n'
        '        exec_command(session=sess_name, file=None, output_image=None, timeout=exec_to, env=None)\n'
        '        sys.stdout = real_stdout\n'
        '        sys.exit(0)\n'
        '    except _EXIT_EXCS as exc:\n'
        '        sys.stdout = real_stdout\n'
        '        rc = _extract_exit_code(exc)\n'
        '        if rc == 0:\n'
        '            sys.exit(0)\n'
        '        out_seen = attempt_buf.getvalue()\n'
        '        s_after = state_obj.store.get(sess_name)\n'
        '        after_last_exec = getattr(s_after, "last_execution", None) if s_after is not None else None\n'
        '        exec_recorded = (s_after is not None and after_last_exec is not None and after_last_exec != prev_last_exec)\n'
        '        started = exec_recorded or ("__VMX_STARTED__" in out_seen) or ("__VMX_RC__=" in out_seen)\n'
        '        low = out_seen.lower()\n'
        '        sess_low = sess_name.lower()\n'
        '        pre_exec_auth = (s_after is None) or any(\n'
        '            m in low for m in (\n'
        '                "appears to be lost (404/401)",\n'
        '                f"session \'{sess_low}\' not found",\n'
        '                f"session {sess_low} not found",\n'
        '            )\n'
        '        )\n'
        '        if allow_retry and attempt == 0 and via_pub and rc == 1 and (not started) and pre_exec_auth:\n'
        '            ok_retry, _ = _refresh_or_restore(force=True)\n'
        '            if ok_retry and _sess_matches_expected(state_obj.store.get(sess_name)):\n'
        '                continue\n'
        '        sys.exit(rc)\n'
    ) % (
        repo_root,
        str(session_name or 'llm'),
        float(exec_timeout),
        str(expected_endpoint or ''),
        str(expected_runtime_name or ''),
        bool(allow_auth_retry),
    )
    sub_env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    try:
        proc = subprocess.run(
            [colab_py, '-u', '-c', helper_code],
            input=str(code or ''),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=int(proc_timeout),
            env=sub_env,
            creationflags=_win_no_window_flags(),
        )
        return proc.returncode, (proc.stdout or '')
    except subprocess.TimeoutExpired:
        return 124, 'timed out after %ds' % int(proc_timeout)
    except OSError as exc:
        return 1, str(exc)


def run_stop_session_subprocess(colab_py, session_name, runtime_name='', endpoint='', timeout=45):
    """Stop & unassign a managed Colab session via Public API first (fallback legacy) and remove matching local state."""
    if not colab_py:
        return False
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import json, sys\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj\n'
        'from core.allocator import _cas_store_remove\n'
        'from core.colab_public_api import wrap_state_for_public_api\n'
        'sname, rt_hint, ep_hint = %r, %r, %r\n'
        'try:\n'
        '    wrap_state_for_public_api(state_obj, require_public_api=False)\n'
        '    s = state_obj.store.get(sname)\n'
        '    s_ep = str(getattr(s, "endpoint", "") or "").strip() if s else ""\n'
        '    s_rt = str(getattr(s, "runtime_name", "") or "").strip() if s else ""\n'
        '    s_rt_short = s_rt.replace("runtimes/", "", 1) if s_rt.startswith("runtimes/") else s_rt\n'
        '    has_target = bool(ep_hint or rt_hint)\n'
        '    rt_hint_short = rt_hint.replace("runtimes/", "", 1) if rt_hint.startswith("runtimes/") else rt_hint\n'
        '    if has_target:\n'
        '        same_local = bool(\n'
        '            s is not None and (\n'
        '                (ep_hint and s_ep and s_ep == ep_hint)\n'
        '                or (rt_hint and s_rt and s_rt == rt_hint)\n'
        '                or (rt_hint_short and (s_ep == rt_hint_short or s_rt_short == rt_hint_short))\n'
        '            )\n'
        '        )\n'
        '        if same_local and ep_hint and s_ep and s_ep != ep_hint and s_ep != rt_hint_short:\n'
        '            same_local = False\n'
        '        if same_local and rt_hint and s_rt and s_rt != rt_hint:\n'
        '            same_local = False\n'
        '        ep = ep_hint or (s_ep if same_local else "")\n'
        '        rt = rt_hint or (s_rt if same_local else "")\n'
        '        url = (getattr(s, "url", "") if same_local else "") or ""\n'
        '    else:\n'
        '        same_local = bool(s is not None)\n'
        '        ep, rt, url = s_ep, s_rt, (getattr(s, "url", "") if s else "")\n'
        '    rt_short_eff = rt.replace("runtimes/", "", 1) if rt.startswith("runtimes/") else rt\n'
        '    if ep or rt or url:\n'
        '        try:\n'
        '            state_obj.client.unassign(ep, runtime_name=rt or None, url=url or None)\n'
        '        except TypeError:\n'
        '            if ep:\n'
        '                state_obj.client.unassign(ep)\n'
        '            else:\n'
        '                raise RuntimeError("cannot unassign runtime_name-only target via legacy client")\n'
        '    if same_local:\n'
        '        try:\n'
        '            _cas_store_remove(\n'
        '                state_obj.store,\n'
        '                sname,\n'
        '                expected_endpoints=[x for x in (ep, rt_short_eff, s_ep) if x],\n'
        '                expected_runtime_name=rt or s_rt,\n'
        '                expected_urls=[url] if url else [],\n'
        '            )\n'
        '        except Exception:\n'
        '            pass\n'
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
