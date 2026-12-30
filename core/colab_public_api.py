"""Colab Public API (colaboratory.googleapis.com) LRO adapter & zero-gcloud free GCP quota project setup.

Aligned with googlecolab/google-colab-cli PR #260 (Public API assign/list/get/unassign) and
PR #368 (quota_project settings), providing:
- Full asynchronous LRO runtime creation (`POST /v1beta/runtimes` + `GET /v1/operations/...:wait`),
  eliminating the ~30s synchronous gateway timeout HTTP 503 on legacy `POST /tun/m/assign`.
- Structured gRPC-to-HTTP error mapping (429 RESOURCE_EXHAUSTED, 412 FAILED_PRECONDITION, etc.).
- Full lifecycle on Public API: list (`GET /v1beta/runtimes`), get/refresh (`GET /v1beta/{name}`),
  and delete (`DELETE /v1beta/{name}?allowMissing=true`).
- Forward compatibility with future google-colab-cli 1.0.0: auto-delegates when the installed
  `colab_cli.client.Client` natively implements `_assign_public` + `quota_project`.
- Zero-gcloud, zero-billing-card free GCP quota project initialization using the existing
  Colab OAuth2 token (`cloud-platform` + `colaboratory` scopes).
"""
import base64
import datetime as dt
import json
import os
import re
import secrets
import time
import uuid
from urllib.parse import urljoin

PUBLIC_API_BASE = 'https://colaboratory.googleapis.com'
CRM_API_BASE = 'https://cloudresourcemanager.googleapis.com'
SERVICE_USAGE_BASE = 'https://serviceusage.googleapis.com'
COLAB_SERVICE_NAME = 'colaboratory.googleapis.com'
DRIVE_SERVICE_NAME = 'drive.googleapis.com'
CLIENT_AGENT = 'colab-cli'
PROJECT_PREFIX = 'colab-cli-public-api-'

# Exact gRPC code -> HTTP status mapping matching google-colab-cli PR #260
GRPC_TO_HTTP_STATUS = {
    3: 400,   # INVALID_ARGUMENT
    4: 504,   # DEADLINE_EXCEEDED
    5: 404,   # NOT_FOUND
    6: 409,   # ALREADY_EXISTS
    7: 403,   # PERMISSION_DENIED
    8: 429,   # RESOURCE_EXHAUSTED
    9: 412,   # FAILED_PRECONDITION
    13: 500,  # INTERNAL
    14: 503,  # UNAVAILABLE
    16: 401,  # UNAUTHENTICATED
}

_PROJECT_ID_RE = re.compile(r'^[a-z][a-z0-9-]{4,28}[a-z0-9]$')


def default_colab_config_dir():
    return os.path.expanduser(os.path.join('~', '.config', 'colab-cli'))


def default_public_api_config_path():
    return os.path.join(default_colab_config_dir(), 'public_api.json')


def default_cli_settings_path():
    return os.path.join(default_colab_config_dir(), 'settings.json')


def validate_project_id(project_id):
    pid = str(project_id or '').strip()
    if not pid or not _PROJECT_ID_RE.match(pid):
        raise ValueError(
            'GCP 项目 ID 格式无效（需为 6–30 位小写字母、数字或连字符，以小写字母开头且不以连字符结尾）'
        )
    return pid


def _atomic_write_json(path, obj):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write((json.dumps(obj, indent=2, ensure_ascii=False) + '\n').encode('utf-8'))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _cli_supports_native_quota_project():
    """Return True when installed google-colab-cli (>= 1.0) natively supports Settings.quota_project."""
    try:
        from colab_cli.state import Settings
        fields = getattr(Settings, 'model_fields', None) or getattr(Settings, '__fields__', {})
        return 'quota_project' in fields
    except Exception:
        return False


def _normalize_account_email(email):
    s = str(email or '').strip().lower()
    return s if ('@' in s and len(s) >= 3) else ''


def extract_credentials_email(creds):
    """Best-effort offline extraction of caller email from google.oauth2 Credentials."""
    if creds is None:
        return ''
    for attr in ('id_token', '_id_token'):
        tok = getattr(creds, attr, None)
        if isinstance(tok, dict):
            em = _normalize_account_email(tok.get('email'))
            if em:
                return em
        elif isinstance(tok, str) and tok.count('.') >= 2:
            try:
                part = tok.split('.')[1]
                part += '=' * (-len(part) % 4)
                raw = base64.urlsafe_b64decode(part.encode('ascii'))
                obj = json.loads(raw.decode('utf-8', 'replace'))
                em = _normalize_account_email(obj.get('email'))
                if em:
                    return em
            except Exception:
                pass
    for attr in ('account', '_account', 'email'):
        em = _normalize_account_email(getattr(creds, attr, None))
        if em:
            return em
    return ''


def resolve_account_email(creds=None, session=None, account_email='', allow_userinfo=False):
    """Resolve current Google account email from explicit arg, creds/token metadata, or optional userinfo."""
    em = _normalize_account_email(account_email) or extract_credentials_email(creds)
    if em:
        return em
    if allow_userinfo and session is not None:
        try:
            r = session.get('https://www.googleapis.com/oauth2/v3/userinfo', timeout=8.0)
            if getattr(r, 'ok', False):
                txt = getattr(r, 'text', '') or ''
                data = json.loads(txt) if txt.strip() else (r.json() if hasattr(r, 'json') else {})
                if isinstance(data, dict):
                    em = _normalize_account_email(data.get('email'))
                    if em:
                        return em
        except Exception:
            pass
    return ''


def _state_has_ready_credentials(state_obj):
    """Return False when `state_obj.client` is an uninitialized lazy colab-cli State property with no stored token.

    Prevents wrap_state_for_public_api() from accidentally triggering colab_cli's interactive
    `input('Enter the authorization code: ')` flow inside non-interactive subprocesses.
    """
    if state_obj is None:
        return False
    if not isinstance(getattr(type(state_obj), 'client', None), property):
        return True
    if getattr(state_obj, '_client', None) is not None:
        return True
    if not hasattr(state_obj, 'auth_provider'):
        return True
    ap = getattr(state_obj, 'auth_provider', '')
    ap_val = str(getattr(ap, 'value', ap) or '').strip().lower()
    if ap_val and ap_val != 'oauth2':
        return True
    try:
        from colab_cli import auth as cauth
        raw_tok = None
        try:
            raw_tok = cauth._get_token_from_keyring()
        except Exception:
            raw_tok = None
        if raw_tok:
            return True
        legacy_path = getattr(cauth, 'LEGACY_TOKEN_PATH', '')
        if legacy_path and os.path.exists(legacy_path):
            return True
        return False
    except Exception:
        return True


def format_public_api_error_hint(status_code, error_reason='', raw_message='', quota_project=''):
    """Return an actionable Chinese guidance string for known Public API 403 quota-project failures."""
    code = int(status_code or 0)
    reason = str(error_reason or '').strip().upper()
    msg_low = str(raw_message or '').lower()
    if code == 403 and (
        reason == 'USER_PROJECT_DENIED'
        or 'user_project_denied' in msg_low
        or 'serviceusage.services.use' in msg_low
        or 'permission to use project' in msg_low
    ):
        qp_txt = (' %s' % quota_project) if quota_project else ''
        return (
            '当前 Google 账号无权使用配额项目%s（403 USER_PROJECT_DENIED），'
            '常见于切换了 Google 账号、原 GCP 项目已删除/停用或缺少 Service Usage Consumer 权限。'
            '请留空项目 ID 后点击「重新开通 Public API」为当前账号重新创建/绑定免费项目。'
            % qp_txt
        )
    return ''


def load_public_api_config(config_path=None, cli_settings_path=None, account_email=''):
    """Load persisted Public API quota_project config, scoped by account_email when known.

    Backward compatible with legacy public_api.json files that do not yet record account_email.
    """
    cfg_path = config_path or default_public_api_config_path()
    cli_path = cli_settings_path or default_cli_settings_path()
    req_email = _normalize_account_email(account_email)
    out = {
        'quota_project': '',
        'enabled': True,
        'public_api_supported': None,
        'verified_at': '',
        'account_email': '',
        'account_projects': {},
        'account_mismatch': False,
        'stale_quota_project': '',
    }
    # Check official CLI settings.json first (e.g. if user ran future CLI 1.0 `colab init-gcp-project`)
    cli_qp = ''
    if cli_path and os.path.isfile(cli_path):
        try:
            with open(cli_path, 'r', encoding='utf-8') as f:
                cobj = json.load(f)
            if isinstance(cobj, dict):
                cli_qp = str(cobj.get('quota_project') or '').strip()
                if cli_qp:
                    out['quota_project'] = cli_qp
                if cobj.get('public_api_supported') is not None:
                    out['public_api_supported'] = bool(cobj['public_api_supported'])
        except (OSError, ValueError):
            pass

    # Overlay dedicated public_api.json (not stripped by colab-cli 0.8.1 update-check saves)
    pub_obj = None
    if cfg_path and os.path.isfile(cfg_path):
        try:
            with open(cfg_path, 'r', encoding='utf-8') as f:
                obj = json.load(f)
            if isinstance(obj, dict):
                pub_obj = obj
                raw_map = obj.get('account_projects')
                if isinstance(raw_map, dict):
                    clean_map = {}
                    for k, v in raw_map.items():
                        nk = _normalize_account_email(k)
                        nv = str(v or '').strip()
                        if nk and nv:
                            clean_map[nk] = nv
                    out['account_projects'] = clean_map
                out['account_email'] = _normalize_account_email(obj.get('account_email'))
                qp = str(obj.get('quota_project') or '').strip()
                unbound_qp = str(obj.get('unbound_quota_project') or '').strip()
                if qp:
                    out['quota_project'] = qp
                elif 'quota_project' in obj and cli_qp and (
                    cli_qp in out['account_projects'].values()
                    or (unbound_qp and cli_qp == unbound_qp)
                ):
                    # Ignore stale settings.json project that belongs to a previously unbound account
                    out['quota_project'] = ''
                    out['public_api_supported'] = None
                if 'enabled' in obj:
                    out['enabled'] = bool(obj['enabled'])
                if obj.get('public_api_supported') is not None:
                    out['public_api_supported'] = bool(obj['public_api_supported'])
                if obj.get('verified_at'):
                    out['verified_at'] = str(obj['verified_at'])
        except (OSError, ValueError):
            pass

    if req_email:
        mapped = out['account_projects'].get(req_email, '')
        if mapped:
            out['quota_project'] = mapped
            out['account_email'] = req_email
            out['account_mismatch'] = False
            if out['public_api_supported'] is None:
                out['public_api_supported'] = True
        elif out['account_email'] and out['account_email'] != req_email:
            # Persisted active quota_project explicitly belongs to a different Google account
            if out['quota_project']:
                out['stale_quota_project'] = out['quota_project']
                out['account_mismatch'] = True
            out['quota_project'] = ''
            out['public_api_supported'] = False
        elif pub_obj is not None and not out['quota_project'] and out['account_projects']:
            # Explicitly unbound after logout/account switch and current account has no mapped project yet
            out['account_mismatch'] = False

    return out


def save_public_api_config(
    quota_project,
    enabled=True,
    public_api_supported=True,
    verified_at='',
    config_path=None,
    cli_settings_path=None,
    account_email='',
    account_projects=None,
    unbound_quota_project='',
):
    """Persist Public API quota_project safely for 0.8.1 and forward-compatibly for 1.0.0."""
    qp = str(quota_project or '').strip()
    if qp:
        qp = validate_project_id(qp)
    cfg_path = config_path or default_public_api_config_path()
    cli_path = cli_settings_path or default_cli_settings_path()
    norm_email = _normalize_account_email(account_email)

    merged_projects = {}
    if cfg_path and os.path.isfile(cfg_path):
        try:
            with open(cfg_path, 'r', encoding='utf-8') as f:
                prev = json.load(f)
            if isinstance(prev, dict):
                prev_map = prev.get('account_projects')
                if isinstance(prev_map, dict):
                    for k, v in prev_map.items():
                        nk = _normalize_account_email(k)
                        nv = str(v or '').strip()
                        if nk and nv:
                            merged_projects[nk] = nv
                prev_email = _normalize_account_email(prev.get('account_email'))
                prev_qp = str(prev.get('quota_project') or '').strip()
                if prev_email and prev_qp and prev_email not in merged_projects:
                    merged_projects[prev_email] = prev_qp
        except (OSError, ValueError):
            pass

    if isinstance(account_projects, dict):
        for k, v in account_projects.items():
            nk = _normalize_account_email(k)
            nv = str(v or '').strip()
            if nk and nv:
                merged_projects[nk] = nv
    if norm_email and qp:
        merged_projects[norm_email] = qp

    payload = {
        'quota_project': qp,
        'enabled': bool(enabled),
        'public_api_supported': public_api_supported,
        'verified_at': verified_at or dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    if norm_email:
        payload['account_email'] = norm_email
    if merged_projects:
        payload['account_projects'] = merged_projects
    if not qp and str(unbound_quota_project or '').strip():
        payload['unbound_quota_project'] = str(unbound_quota_project).strip()
    _atomic_write_json(cfg_path, payload)

    # Forward-compatible sync into ~/.config/colab-cli/settings.json:
    # Only set use_public_api=True in CLI's own settings.json when installed CLI natively supports
    # quota_project (1.0.0+), because 0.8.1 doesn't send x-goog-user-project and would 403 on plain CLI calls.
    try:
        cli_obj = {}
        if cli_path and os.path.isfile(cli_path):
            with open(cli_path, 'r', encoding='utf-8') as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                cli_obj = loaded
        if qp:
            cli_obj['quota_project'] = qp
        else:
            cli_obj.pop('quota_project', None)
        if public_api_supported is not None:
            cli_obj['public_api_supported'] = bool(public_api_supported)
        else:
            cli_obj.pop('public_api_supported', None)
        if _cli_supports_native_quota_project():
            cli_obj['use_public_api'] = bool(enabled and qp)
        elif not qp and 'use_public_api' in cli_obj:
            cli_obj['use_public_api'] = False
        if cli_path:
            _atomic_write_json(cli_path, cli_obj)
    except Exception:
        pass
    return payload


def unbind_active_public_api_account(prev_email='', config_path=None, cli_settings_path=None):
    """Clear active quota_project on logout while preserving per-account project mapping."""
    cfg_path = config_path or default_public_api_config_path()
    cli_path = cli_settings_path or default_cli_settings_path()
    has_pub = bool(cfg_path and os.path.isfile(cfg_path))
    cur = load_public_api_config(config_path=cfg_path, cli_settings_path=cli_path)
    if not has_pub and not cur.get('quota_project'):
        return {'changed': False, 'quota_project': ''}

    prev_e = _normalize_account_email(prev_email)
    existing_acct = _normalize_account_email(cur.get('account_email'))
    existing_qp = str(cur.get('quota_project') or '').strip()
    prev_unbound = ''
    if has_pub:
        try:
            with open(cfg_path, 'r', encoding='utf-8') as f:
                raw_prev = json.load(f)
            if isinstance(raw_prev, dict):
                prev_unbound = str(raw_prev.get('unbound_quota_project') or '').strip()
        except (OSError, ValueError):
            pass
    proj_map = dict(cur.get('account_projects') or {})
    if existing_qp:
        owner = existing_acct or prev_e
        if owner:
            proj_map[owner] = existing_qp

    save_public_api_config(
        quota_project='',
        enabled=bool(cur.get('enabled', True)),
        public_api_supported=None,
        verified_at=str(cur.get('verified_at') or ''),
        config_path=cfg_path,
        cli_settings_path=cli_path,
        account_email='',
        account_projects=proj_map,
        unbound_quota_project=(existing_qp or prev_unbound),
    )
    return {'changed': True, 'quota_project': ''}


def switch_public_api_account(new_email='', prev_email='', config_path=None, cli_settings_path=None):
    """Reconcile persisted quota_project when signing in or switching Google accounts."""
    cfg_path = config_path or default_public_api_config_path()
    cli_path = cli_settings_path or default_cli_settings_path()
    has_pub = bool(cfg_path and os.path.isfile(cfg_path))
    cur = load_public_api_config(config_path=cfg_path, cli_settings_path=cli_path)
    proj_map = dict(cur.get('account_projects') or {})
    existing_qp = str(cur.get('quota_project') or '').strip()
    existing_acct = _normalize_account_email(cur.get('account_email'))
    new_e = _normalize_account_email(new_email)
    prev_e = _normalize_account_email(prev_email)

    if not has_pub and not existing_qp and not proj_map:
        return {'changed': False, 'quota_project': '', 'cleared': False}

    # Remember previous owner's project before switching (only when owner is unambiguous)
    if existing_qp:
        if existing_acct:
            proj_map[existing_acct] = existing_qp
        elif prev_e:
            proj_map[prev_e] = existing_qp

    if not new_e:
        return {'changed': False, 'quota_project': existing_qp, 'cleared': False}

    mapped = proj_map.get(new_e, '')
    if mapped:
        save_public_api_config(
            quota_project=mapped,
            enabled=bool(cur.get('enabled', True)),
            public_api_supported=True,
            verified_at=str(cur.get('verified_at') or ''),
            config_path=cfg_path,
            cli_settings_path=cli_path,
            account_email=new_e,
            account_projects=proj_map,
        )
        return {'changed': True, 'quota_project': mapped, 'cleared': False}

    account_changed = (
        (bool(prev_e) and new_e != prev_e)
        or (bool(existing_acct) and new_e != existing_acct)
    )
    if account_changed:
        save_public_api_config(
            quota_project='',
            enabled=bool(cur.get('enabled', True)),
            public_api_supported=None,
            verified_at=str(cur.get('verified_at') or ''),
            config_path=cfg_path,
            cli_settings_path=cli_path,
            account_email=new_e,
            account_projects=proj_map,
            unbound_quota_project=existing_qp,
        )
        return {'changed': True, 'quota_project': '', 'cleared': True}

    # Same account re-auth (or unambiguous owner) keeps existing_qp and binds account_email
    if existing_qp and (prev_e == new_e or existing_acct == new_e):
        proj_map[new_e] = existing_qp
        save_public_api_config(
            quota_project=existing_qp,
            enabled=bool(cur.get('enabled', True)),
            public_api_supported=cur.get('public_api_supported'),
            verified_at=str(cur.get('verified_at') or ''),
            config_path=cfg_path,
            cli_settings_path=cli_path,
            account_email=new_e,
            account_projects=proj_map,
        )
        return {'changed': True, 'quota_project': existing_qp, 'cleared': False}

    # Ambiguous legacy file (no prev_email and no recorded account_email): keep as-is and let remote probe verify
    return {'changed': False, 'quota_project': existing_qp, 'cleared': False}


def normalize_proxy_url(url):
    return url.rstrip('/') if isinstance(url, str) else ''


def _parse_expire_seconds(expire_time_str):
    if not expire_time_str:
        return 3600
    try:
        parsed = dt.datetime.fromisoformat(str(expire_time_str).replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return max(0, int((parsed - dt.datetime.now(dt.timezone.utc)).total_seconds()))
    except Exception:
        return 3600


def _map_public_spec(spec):
    """Map Public API runtimeSpec dict to (variant_name, accelerator_str, shape_name)."""
    spec = spec if isinstance(spec, dict) else {}
    v_raw = str(spec.get('variant') or 'VARIANT_CPU').upper()
    if 'GPU' in v_raw:
        variant = 'GPU'
    elif 'TPU' in v_raw:
        variant = 'TPU'
    else:
        variant = 'DEFAULT'
    acc = str(spec.get('accelerator') or 'NONE').upper()
    if not acc:
        acc = 'NONE'
    s_raw = str(spec.get('shape') or 'SHAPE_STANDARD').upper()
    shape = 'HIGH_RAM' if 'HIGHMEM' in s_raw or 'HIGH_RAM' in s_raw else 'STANDARD'
    return variant, acc, shape


class _EnumLike:
    def __init__(self, name, value=None):
        self.name = str(name)
        self.value = self.name if value is None else value

    def __str__(self):
        return str(self.value)


class PublicProxyInfo:
    """Duck-type compatible with colab_cli.client.RuntimeProxyInfo."""

    def __init__(self, url, token, token_expires_in_seconds=3600):
        self.url = str(url or '')
        self.token = str(token or '')
        if token_expires_in_seconds is None or token_expires_in_seconds == '':
            self.token_expires_in_seconds = 3600
        else:
            self.token_expires_in_seconds = max(0, int(token_expires_in_seconds))

    def expires_at(self):
        return dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=self.token_expires_in_seconds)


class PublicListedAssignment:
    """Duck-type compatible with colab_cli.client.ListedAssignment (+ PR #260 .name)."""

    def __init__(self, name, endpoint, accelerator, variant_name, shape_name, proxy_info):
        self.name = str(name or '')
        # Fallback to runtime_id when COLAB_INTERNAL connectionInfo.endpoint is omitted
        self.endpoint = str(endpoint or '') or self.name.replace('runtimes/', '', 1)
        self.accelerator = _EnumLike(accelerator, accelerator)
        v_int = {'DEFAULT': 0, 'GPU': 1, 'TPU': 2}.get(variant_name, 0)
        self.variant = _EnumLike(variant_name, v_int)
        s_int = 1 if shape_name == 'HIGH_RAM' else 0
        self.machine_shape = _EnumLike(shape_name, s_int)
        self.runtime_proxy_info = proxy_info


class PublicAssignResult:
    """Duck-type compatible with colab_cli.client.PostAssignmentResponse / Assignment."""

    def __init__(self, runtime_name, endpoint, accelerator, variant_name, proxy_info):
        self.runtime_name = str(runtime_name or '')
        self.endpoint = str(endpoint or '') or self.runtime_name.replace('runtimes/', '', 1)
        self.accelerator = _EnumLike(accelerator, accelerator)
        v_int = {'DEFAULT': 0, 'GPU': 1, 'TPU': 2}.get(variant_name, 0)
        self.variant = _EnumLike(variant_name, v_int)
        self.runtime_proxy_info = proxy_info


def _build_scoped_session(base_session, quota_project):
    """Return an AuthorizedSession pinned to `quota_project` without mutating the base session."""
    if not quota_project or base_session is None:
        return base_session
    creds = getattr(base_session, 'credentials', None)
    if creds is not None and hasattr(creds, 'with_quota_project'):
        try:
            from google.auth.transport.requests import AuthorizedSession
            return AuthorizedSession(creds.with_quota_project(quota_project))
        except Exception:
            pass
    return base_session


_QUOTA_OR_PERMISSION_REASONS = frozenset({
    'QUOTA_EXCEEDED',
    'RATE_LIMIT_EXCEEDED',
    'PERMISSION_DENIED',
    'ACCESS_TOKEN_SCOPE_INSUFFICIENT',
    'SERVICE_DISABLED',
    'BILLING_DISABLED',
    'BILLING_NOT_ENABLED',
    'CONSUMER_INVALID',
    'CONSUMER_SUSPENDED',
    'USER_PROJECT_DENIED',
    'API_KEY_INVALID',
    'INSUFFICIENT_BALANCE',
    'INSUFFICIENT_COMPUTE_UNITS',
    'NOT_ENTITLED',
    'ENTITLEMENT_REQUIRED',
    'ACCOUNT_SUSPENDED',
    'TOS_NOT_ACCEPTED',
})


def _extract_google_error_info(err_obj):
    """Extract structured (reason, domain, metadata, status, message) from a Google RPC error dict."""
    if not isinstance(err_obj, dict):
        return '', '', {}, '', ''
    status = str(err_obj.get('status') or '').strip()
    message = str(err_obj.get('message') or '').strip()
    reason = ''
    domain = ''
    metadata = {}
    details = err_obj.get('details')
    if isinstance(details, list):
        for item in details:
            if not isinstance(item, dict):
                continue
            atype = str(item.get('@type') or '')
            if atype.endswith('google.rpc.ErrorInfo') or ('reason' in item and isinstance(item.get('reason'), str)):
                cand_reason = str(item.get('reason') or '').strip().upper()
                if cand_reason:
                    reason = cand_reason
                    domain = str(item.get('domain') or '').strip()
                    md = item.get('metadata')
                    metadata = dict(md) if isinstance(md, dict) else {}
                    break
    return reason, domain, metadata, status, message


def is_quota_or_permission_reason(reason):
    """Return True when a structured ErrorInfo.reason indicates quota/billing/permission denial rather than stockout."""
    r = str(reason or '').strip().upper()
    if not r:
        return False
    if r in _QUOTA_OR_PERMISSION_REASONS:
        return True
    if any(k in r for k in ('STOCKOUT', 'TOO_MANY_ASSIGNMENTS', 'ASSIGNMENT_LIMIT', 'CAPACITY', 'GPU_UNAVAILABLE')):
        return False
    return any(k in r for k in (
        'QUOTA', 'BILLING', 'PERMISSION', 'ENTITLEMENT',
        'SERVICE_DISABLED', 'CONSUMER_INVALID', 'USER_PROJECT', 'BALANCE', 'SUSPENDED',
    ))


class PublicApiError(Exception):
    """HTTP/gRPC error raised by PublicApiClient, duck-compatible with ColabRequestError."""

    def __init__(
        self,
        message,
        status_code=500,
        grpc_code=None,
        response=None,
        response_body='',
        api_phase='',
        lro_terminal=False,
        error_reason='',
        error_domain='',
        error_status='',
    ):
        super().__init__(message)
        self.status_code = int(status_code or 500)
        self.grpc_code = grpc_code
        self.response = response
        self.response_body = str(response_body or '')
        self.api_phase = str(api_phase or '')
        self.lro_terminal = bool(lro_terminal)
        self.error_reason = str(error_reason or '')
        self.error_domain = str(error_domain or '')
        self.error_status = str(error_status or '')


class PublicApiClient:
    """Official Colab Public API (colaboratory.googleapis.com) client compatible with 0.8.1 and 1.0.0."""

    def __init__(
        self,
        session,
        quota_project,
        legacy_client=None,
        base_url=PUBLIC_API_BASE,
        too_many_exc_cls=None,
        request_exc_cls=None,
        clock_fn=time.time,
        sleep_fn=time.sleep,
        log_fn=None,
    ):
        self.quota_project = str(quota_project or '').strip()
        self.base_url = str(base_url or PUBLIC_API_BASE).rstrip('/')
        self.base_session = session
        self.session = _build_scoped_session(session, self.quota_project)
        self.legacy_client = legacy_client
        self._too_many_exc_cls = too_many_exc_cls
        self._request_exc_cls = request_exc_cls
        self._clock = clock_fn
        self._sleep = sleep_fn
        self._log = log_fn or (lambda msg: None)
        self.use_public_api = True

        # Auto-detect future google-colab-cli 1.0.0 native Public API implementation
        self._native_v1 = bool(
            legacy_client is not None
            and hasattr(legacy_client, '_assign_public')
            and hasattr(legacy_client, '_unassign_public')
            and getattr(legacy_client, 'use_public_api', False)
            and getattr(legacy_client, 'quota_project', None)
        )

    def _raise_too_many(
        self,
        msg,
        api_phase='',
        lro_terminal=False,
        error_reason='',
        error_domain='',
        error_status='',
        response=None,
        response_body='',
    ):
        if self._too_many_exc_cls is not None:
            err = self._too_many_exc_cls(msg)
        else:
            try:
                from colab_cli.client import TooManyAssignmentsError
                err = TooManyAssignmentsError(msg)
            except ImportError:
                err = PublicApiError(msg, status_code=412, grpc_code=9)
        err.api_phase = str(api_phase or '')
        err.lro_terminal = bool(lro_terminal)
        err.error_reason = str(error_reason or '')
        err.error_domain = str(error_domain or '')
        err.error_status = str(error_status or '')
        if response is not None and not hasattr(err, 'response'):
            err.response = response
        if response_body and not hasattr(err, 'response_body'):
            err.response_body = str(response_body)
        raise err

    def _raise_request_error(
        self,
        msg,
        status_code,
        response=None,
        response_body='',
        grpc_code=None,
        lro_terminal=False,
        api_phase='',
        error_reason='',
        error_domain='',
        error_status='',
    ):
        if response is None:
            try:
                import requests
                response = requests.Response()
                response.status_code = int(status_code or 500)
                response.reason = msg[:200]
            except Exception:
                response = type('_Resp', (), {'status_code': int(status_code or 500), 'headers': {}, 'text': str(response_body or msg)})()
        if self._request_exc_cls is not None:
            try:
                err = self._request_exc_cls(msg, request=None, response=response, response_body=response_body)
            except TypeError:
                err = self._request_exc_cls(msg)
                err.response = response
                err.status_code = int(status_code or 500)
                err.response_body = response_body
        else:
            try:
                from colab_cli.client import ColabRequestError
                err = ColabRequestError(msg, request=None, response=response, response_body=response_body)
            except ImportError:
                err = PublicApiError(msg, status_code=status_code, grpc_code=grpc_code, response=response, response_body=response_body)
        err.grpc_code = grpc_code
        err.lro_terminal = bool(lro_terminal)
        err.api_phase = str(api_phase or '')
        err.error_reason = str(error_reason or '')
        err.error_domain = str(error_domain or '')
        err.error_status = str(error_status or '')
        raise err

    def _request_json(self, method, path, params=None, json_body=None, timeout=60.0, api_phase=''):
        url = urljoin(self.base_url + '/', path.lstrip('/'))
        headers = {
            'Accept': 'application/json',
            'X-Colab-Client-Agent': CLIENT_AGENT,
        }
        if self.quota_project:
            headers['x-goog-user-project'] = self.quota_project
        kwargs = {'headers': headers, 'params': params, 'timeout': float(timeout)}
        if json_body is not None:
            kwargs['json'] = json_body
        elif method.upper() == 'POST':
            kwargs['data'] = b'{}'

        resp = self.session.request(method.upper(), url, **kwargs)
        text = getattr(resp, 'text', '') or ''
        ok = bool(getattr(resp, 'ok', False))
        status_code = int(getattr(resp, 'status_code', 500) or 500)
        if not ok:
            reason = getattr(resp, 'reason', '') or ('HTTP %d' % status_code)
            detail = reason
            err_reason = ''
            err_domain = ''
            err_status = ''
            try:
                err_obj = json.loads(text).get('error') if text else None
                if isinstance(err_obj, dict):
                    err_reason, err_domain, _md, err_status, err_msg = _extract_google_error_info(err_obj)
                    if err_msg:
                        detail = '%s: %s' % (err_status or reason, err_msg)
                    if err_reason:
                        detail = '[%s] %s' % (err_reason, detail)
            except Exception:
                pass
            if status_code == 412 and not is_quota_or_permission_reason(err_reason):
                self._raise_too_many(
                    detail,
                    api_phase=api_phase,
                    error_reason=err_reason,
                    error_domain=err_domain,
                    error_status=err_status,
                    response=resp,
                    response_body=text,
                )
            self._raise_request_error(
                'Public API %s %s failed (%s): %s' % (method.upper(), path, status_code, detail),
                status_code=status_code,
                response=resp,
                response_body=text,
                api_phase=api_phase,
                error_reason=err_reason,
                error_domain=err_domain,
                error_status=err_status,
            )
        if not text.strip():
            return {}
        return json.loads(text)

    def _parse_runtime(self, rt_obj):
        rt = rt_obj if isinstance(rt_obj, dict) else {}
        name = str(rt.get('name') or '')
        conn = rt.get('connectionInfo') or rt.get('connection_info') or {}
        spec = rt.get('runtimeSpec') or rt.get('runtime_spec') or {}
        variant_name, acc, shape_name = _map_public_spec(spec)
        proxy = PublicProxyInfo(
            url=conn.get('url') or '',
            token=conn.get('token') or '',
            token_expires_in_seconds=_parse_expire_seconds(conn.get('expireTime') or conn.get('expire_time')),
        )
        ep = str(conn.get('endpoint') or '').strip()
        return name, ep, acc, variant_name, shape_name, proxy

    def get_consumption_user_info(self):
        """CCU balance endpoint remains on /tun/m/ccu-info even in official CLI 1.0."""
        if self.legacy_client is not None and hasattr(self.legacy_client, 'get_consumption_user_info'):
            return self.legacy_client.get_consumption_user_info()
        raise RuntimeError('consumption info client unavailable')

    def list_assignments(self):
        if self._native_v1:
            return self.legacy_client.list_assignments()
        data = self._request_json('GET', '/v1beta/runtimes', timeout=30.0)
        items = data.get('runtimes') or []
        out = []
        for r in items:
            name, ep, acc, variant_name, shape_name, proxy = self._parse_runtime(r)
            out.append(PublicListedAssignment(name, ep, acc, variant_name, shape_name, proxy))
        return out

    def get_runtime(self, runtime_name, api_phase='precheck'):
        """Fetch a single Runtime by resource name (`runtimes/r-...` or `r-...`)."""
        target = str(runtime_name or '').strip()
        if not target:
            return None
        if not target.startswith('runtimes/'):
            target = 'runtimes/' + target
        if self._native_v1 and hasattr(self.legacy_client, 'get_runtime'):
            return self.legacy_client.get_runtime(target)
        data = self._request_json('GET', '/v1beta/' + target, timeout=30.0, api_phase=api_phase)
        name, ep, acc, variant_name, shape_name, proxy = self._parse_runtime(data)
        return PublicAssignResult(name, ep, acc, variant_name, proxy)

    def _get_assignment(self, notebook_hash, variant=None, accelerator=None, shape=None):
        """Ownership reconciliation probe matching allocator's GET /tun/m/assign?nbh=... contract."""
        runtime_id = 'r-%s' % notebook_hash
        try:
            return self.get_runtime('runtimes/' + runtime_id, api_phase='precheck')
        except Exception as exc:
            code = getattr(exc, 'status_code', None) or getattr(getattr(exc, 'response', None), 'status_code', None)
            if code == 404:
                return None
            raise

    def get_operation(self, op_name, api_phase='precheck'):
        """Fetch an asynchronous LRO operation status (`GET /v1/{op_name}`).

        Fail-closed: propagates HTTP 404 and all transport/auth/quota errors so callers never
        mistake an uncertain operation lookup for confirmed non-existence.
        """
        target = str(op_name or '').strip().lstrip('/')
        if not target:
            return None
        return self._request_json('GET', '/v1/' + target, timeout=20.0, api_phase=api_phase)

    def cancel_operation(self, op_name):
        """Best-effort Google LRO cancel (`POST /v1/{op_name}:cancel`); returns True only if accepted."""
        target = str(op_name or '').strip().lstrip('/')
        if not target:
            return False
        try:
            self._request_json('POST', '/v1/%s:cancel' % target, json_body={}, timeout=15.0, api_phase='cancel')
            return True
        except Exception:
            return False

    def assign(
        self,
        notebook_hash,
        variant=None,
        accelerator=None,
        shape=None,
        cancel_event=None,
        lro_timeout_s=180.0,
        on_operation=None,
        resume_op_name='',
        request_id='',
        on_request_id=None,
        on_lro_terminal=None,
    ):
        """Allocate a runtime via Colab Public API asynchronous LRO (`POST /v1beta/runtimes`)."""
        if self._native_v1:
            return self.legacy_client.assign(
                notebook_hash, variant=variant, accelerator=accelerator, shape=shape
            )

        runtime_id = 'r-%s' % notebook_hash
        req_id = str(request_id or '').strip() or str(uuid.uuid4())
        v_str = str(getattr(variant, 'value', variant) or 'DEFAULT').upper()
        if 'GPU' in v_str:
            pub_variant = 'VARIANT_GPU'
        elif 'TPU' in v_str:
            pub_variant = 'VARIANT_TPU'
        else:
            pub_variant = 'VARIANT_CPU'

        pub_acc = str(getattr(accelerator, 'value', accelerator) or 'NONE').upper()
        s_str = str(getattr(shape, 'name', getattr(shape, 'value', shape)) or 'STANDARD').upper()
        pub_shape = 'SHAPE_HIGHMEM' if ('HIGH' in s_str or s_str == '1') else 'SHAPE_STANDARD'

        op = None
        resumed = str(resume_op_name or '').strip().lstrip('/')
        if resumed:
            try:
                prev_op = self.get_operation(resumed, api_phase='precheck')
            except Exception as exc:
                # Fail-closed on ANY LRO lookup error (400/401/403/404/412/429/5xx/network):
                # On 404, try a read-only runtime lookup in case the runtime already settled;
                # otherwise NEVER clear pending state and NEVER fall through to minting a new requestId/POST!
                pcode = getattr(exc, 'status_code', None) or getattr(getattr(exc, 'response', None), 'status_code', None)
                if pcode == 404:
                    try:
                        existing_rt = self.get_runtime('runtimes/' + runtime_id, api_phase='precheck')
                        if existing_rt is not None:
                            return existing_rt
                    except Exception:
                        pass
                if not getattr(exc, 'api_phase', ''):
                    try:
                        exc.api_phase = 'precheck'
                    except Exception:
                        pass
                raise

            if not isinstance(prev_op, dict) or not prev_op:
                self._raise_request_error(
                    'Invalid Public API LRO status payload for %s' % resumed,
                    status_code=502,
                    api_phase='precheck',
                )
            prev_err = prev_op.get('error')
            if prev_op.get('done') and isinstance(prev_err, dict) and prev_err:
                gcode = int(prev_err.get('code') or 13)
                if gcode == 6:
                    # ALREADY_EXISTS -> read-only recovery of our exact runtimeId
                    rt_res = self.get_runtime('runtimes/' + runtime_id, api_phase='poll')
                    if rt_res is not None:
                        return rt_res
                # Confirmed terminal LRO error -> notify allocator to transition to idle before fresh POST
                if callable(on_lro_terminal):
                    on_lro_terminal(resumed, prev_err)
                req_id = str(uuid.uuid4())
                resumed = ''
            else:
                op = prev_op
                if not op.get('name'):
                    op['name'] = resumed
                self._log('public-api: reconciling persisted LRO %s (done=%s)' % (resumed, bool(op.get('done'))))

        if op is None:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError('Public API allocation cancelled before POST')
            # MUST persist idempotency requestId BEFORE dispatching POST /v1beta/runtimes.
            # Any persistence failure (e.g. OSError / disk full) MUST propagate and abort POST!
            if callable(on_request_id):
                on_request_id(req_id, 'runtimes/' + runtime_id)
            op = self._request_json(
                'POST',
                '/v1beta/runtimes',
                params={'runtimeId': runtime_id, 'requestId': req_id},
                json_body={
                    'runtimeSpec': {
                        'variant': pub_variant,
                        'accelerator': pub_acc,
                        'shape': pub_shape,
                    }
                },
                timeout=45.0,
                api_phase='create',
            )

        # Persist operation name immediately; if saving op_name fails on disk, keep op_name in memory
        # and rely on the pre-persisted request_id on disk (NEVER treat as clean/clearable!).
        op_name = str(op.get('name') or resumed or '').lstrip('/')
        if op_name and callable(on_operation):
            try:
                on_operation(op_name, 'runtimes/' + runtime_id)
            except Exception as persist_exc:
                self._log('public-api warn: failed to persist LRO %s (%r); keeping pre-persisted requestId and in-memory op' % (op_name, persist_exc))

        poll_deadline = self._clock() + max(30.0, float(lro_timeout_s))
        use_wait_suffix = True
        while not op.get('done'):
            if cancel_event is not None and cancel_event.is_set():
                err_int = InterruptedError('Public API LRO cancelled by user')
                err_int.op_name = op_name
                err_int.runtime_id = runtime_id
                raise err_int
            if not op_name:
                break
            rem = poll_deadline - self._clock()
            if rem <= 0:
                self._raise_request_error(
                    'Timed out waiting for Public API runtime LRO %s' % op_name,
                    status_code=504,
                    grpc_code=4,
                    response_body=json.dumps(op, ensure_ascii=False),
                    api_phase='poll',
                    lro_terminal=False,
                )
            wait_sec = max(5, min(30, int(rem)))
            try:
                if use_wait_suffix:
                    op = self._request_json(
                        'GET',
                        '/v1/%s:wait' % op_name,
                        params={'timeout': '%ds' % wait_sec},
                        timeout=wait_sec + 15.0,
                        api_phase='poll',
                    )
                else:
                    self._sleep(min(3.0, max(0.5, rem)))
                    op = self._request_json('GET', '/v1/%s' % op_name, timeout=30.0, api_phase='poll')
            except Exception as poll_exc:
                pcode = getattr(poll_exc, 'status_code', None) or getattr(getattr(poll_exc, 'response', None), 'status_code', None)
                if use_wait_suffix and pcode in (404, 405, 501):
                    use_wait_suffix = False
                    continue
                if not getattr(poll_exc, 'api_phase', ''):
                    try:
                        poll_exc.api_phase = 'poll'
                    except Exception:
                        pass
                raise

        err = op.get('error')
        if isinstance(err, dict) and err:
            gcode = int(err.get('code') or 13)
            err_reason, err_domain, _md, err_status, err_msg = _extract_google_error_info(err)
            gmsg = err_msg or 'Public API runtime creation failed'
            if err_reason:
                gmsg = '[%s] %s' % (err_reason, gmsg)
            if gcode == 9:
                if is_quota_or_permission_reason(err_reason):
                    self._raise_request_error(
                        'Public API LRO rejected (gRPC 9 / HTTP 412): %s' % gmsg,
                        status_code=412,
                        grpc_code=9,
                        response_body=json.dumps(op, ensure_ascii=False),
                        lro_terminal=True,
                        api_phase='lro_result',
                        error_reason=err_reason,
                        error_domain=err_domain,
                        error_status=err_status,
                    )
                self._raise_too_many(
                    gmsg,
                    api_phase='lro_result',
                    lro_terminal=True,
                    error_reason=err_reason,
                    error_domain=err_domain,
                    error_status=err_status,
                    response_body=json.dumps(op, ensure_ascii=False),
                )
            if gcode == 6:
                # ALREADY_EXISTS -> idempotent recovery of our exact runtimeId!
                rt_res = self.get_runtime('runtimes/' + runtime_id, api_phase='poll')
                if rt_res is not None:
                    return rt_res
            http_code = GRPC_TO_HTTP_STATUS.get(gcode, 503)
            self._raise_request_error(
                'Public API LRO failed (gRPC %d / HTTP %d): %s' % (gcode, http_code, gmsg),
                status_code=http_code,
                grpc_code=gcode,
                response_body=json.dumps(op, ensure_ascii=False),
                lro_terminal=True,
                api_phase='lro_result',
                error_reason=err_reason,
                error_domain=err_domain,
                error_status=err_status,
            )

        rt_dict = op.get('response') if isinstance(op.get('response'), dict) else {}
        if not rt_dict:
            # Defensive fallback: fetch by runtimeId if LRO finished with empty response envelope
            rt_res = self.get_runtime('runtimes/' + runtime_id, api_phase='poll')
            if rt_res is not None:
                return rt_res
            self._raise_request_error(
                'Public API LRO completed without runtime payload',
                status_code=503,
                response_body=json.dumps(op, ensure_ascii=False),
                api_phase='poll',
                lro_terminal=False,
            )

        name, ep, acc, variant_name, _shape, proxy = self._parse_runtime(rt_dict)
        return PublicAssignResult(name, ep, acc, variant_name, proxy)

    def unassign(self, endpoint='', runtime_name=None, url=None):
        """Delete a runtime via `DELETE /v1beta/{runtime_name}?allowMissing=true`."""
        if self._native_v1:
            return self.legacy_client.unassign(endpoint, runtime_name=runtime_name, url=url)

        target = str(runtime_name or '').strip()
        ep = str(endpoint or '').strip()
        norm_url = normalize_proxy_url(url)

        if not target:
            if ep.startswith('runtimes/'):
                target = ep
            elif ep.startswith('r-'):
                target = 'runtimes/' + ep
            elif ep or norm_url:
                cur = self.list_assignments()
                by_ep = {a.endpoint: a.name for a in cur if a.endpoint and a.name}
                by_url = {
                    normalize_proxy_url(a.runtime_proxy_info.url): a.name
                    for a in cur
                    if a.name and normalize_proxy_url(getattr(a.runtime_proxy_info, 'url', ''))
                }
                target = by_ep.get(ep) or by_url.get(norm_url) or ''
                if not target:
                    # Already gone on server
                    return None

        if not target:
            return None
        if not target.startswith('runtimes/'):
            target = 'runtimes/' + target
        return self._request_json('DELETE', '/v1beta/' + target, params={'allowMissing': 'true'}, timeout=30.0)


def probe_public_api_status(creds, config_path=None, cli_settings_path=None, session=None, account_email=''):
    """Read-only check of Public API readiness & configured free GCP quota project (0 CU, no VM created)."""
    acct = _normalize_account_email(account_email) or extract_credentials_email(creds)
    cfg = load_public_api_config(
        config_path=config_path,
        cli_settings_path=cli_settings_path,
        account_email=acct,
    )
    qp = str(cfg.get('quota_project') or '').strip()
    mismatch = bool(cfg.get('account_mismatch'))
    out = {
        'configured': bool(qp),
        'enabled': bool(cfg.get('enabled', True)),
        'ready': False,
        'quota_project': qp,
        'http_status': None,
        'runtimes_count': None,
        'error': '',
        'error_reason': '',
        'account_mismatch': mismatch,
    }
    if mismatch:
        out['error_reason'] = 'ACCOUNT_MISMATCH'
        out['error'] = (
            '当前登录的 Google 账号尚未绑定自己的免费 GCP 配额项目（本机原配置属于其他账号），'
            '请点击「一键开通 Public API」为当前账号自动创建并启用。'
        )
        return out
    if not qp:
        return out
    if session is None and creds is not None:
        from google.auth.transport.requests import AuthorizedSession
        session = AuthorizedSession(creds)
    if session is None:
        return out
    scoped = _build_scoped_session(session, qp)
    try:
        r = scoped.get(
            PUBLIC_API_BASE + '/v1beta/runtimes',
            headers={
                'Accept': 'application/json',
                'X-Colab-Client-Agent': CLIENT_AGENT,
                'x-goog-user-project': qp,
            },
            timeout=15.0,
        )
        out['http_status'] = int(getattr(r, 'status_code', 0) or 0)
        if getattr(r, 'ok', False):
            data = json.loads(r.text) if (getattr(r, 'text', '') or '').strip() else {}
            out['ready'] = True
            out['runtimes_count'] = len(data.get('runtimes') or [])
            return out
        err_msg = getattr(r, 'reason', '') or ('HTTP %s' % out['http_status'])
        err_reason = ''
        try:
            err_obj = json.loads(r.text).get('error') if (getattr(r, 'text', '') or '').strip() else None
            if isinstance(err_obj, dict):
                err_reason, _d, _md, _st, em = _extract_google_error_info(err_obj)
                if em:
                    err_msg = em
        except Exception:
            pass
        out['error_reason'] = err_reason
        friendly = format_public_api_error_hint(out['http_status'], err_reason, err_msg, quota_project=qp)
        out['error'] = friendly or str(err_msg)[:220]
    except Exception as exc:
        out['error'] = str(exc)[:220]
    return out


def _poll_gcp_operation(session, base_url, op_name, headers=None, timeout_s=60.0, sleep_fn=time.sleep, clock_fn=time.time):
    op_path = str(op_name or '').lstrip('/')
    if not op_path:
        return {'done': True}
    url = base_url.rstrip('/') + '/v1/' + op_path
    deadline = clock_fn() + float(timeout_s)
    last = {}
    while clock_fn() < deadline:
        r = session.get(url, headers=headers or {}, timeout=20.0)
        if getattr(r, 'ok', False):
            last = json.loads(r.text) if (r.text or '').strip() else {}
            if last.get('done'):
                return last
        sleep_fn(1.5)
    return last


def list_active_gcp_projects(session):
    """Return list of {'project_id', 'name'} for active GCP projects visible to the OAuth user."""
    r = session.get(
        CRM_API_BASE + '/v1/projects',
        params={'filter': 'lifecycleState:ACTIVE'},
        headers={'Accept': 'application/json'},
        timeout=20.0,
    )
    if not getattr(r, 'ok', False):
        return []
    data = json.loads(r.text) if (r.text or '').strip() else {}
    projects = []
    for p in data.get('projects') or []:
        pid = str(p.get('projectId') or '').strip()
        if pid:
            projects.append({'project_id': pid, 'name': str(p.get('name') or pid)})
    return projects


def init_free_quota_project(
    creds,
    existing_project_id='',
    config_path=None,
    cli_settings_path=None,
    base_session=None,
    sleep_fn=time.sleep,
    clock_fn=time.time,
    log_fn=None,
    account_email='',
):
    """One-click zero-gcloud setup of a free GCP quota project with colaboratory.googleapis.com enabled.

    Idempotent:
    1. If `existing_project_id` is given, validates and binds it.
    2. Otherwise reuses an existing active `colab-cli-public-api-*` project if present.
    3. Otherwise creates `colab-cli-public-api-<8 hex>` (free, no billing account required).
    4. Enables `colaboratory.googleapis.com` via Service Usage API.
    5. Verifies read-only `GET /v1beta/runtimes` returns HTTP 200.
    6. Persists config to `~/.config/colab-cli/public_api.json` (+ forward-compat `settings.json`).
    """
    log = log_fn or (lambda msg: None)
    if base_session is None:
        from google.auth.transport.requests import AuthorizedSession
        base_session = AuthorizedSession(creds)

    pid = str(existing_project_id or '').strip()
    created = False
    reused = False

    if pid:
        pid = validate_project_id(pid)
        reused = True
        log('public-api init: using specified GCP project %s' % pid)
    else:
        projects = list_active_gcp_projects(base_session)
        existing_dedicated = [p for p in projects if p['project_id'].startswith(PROJECT_PREFIX)]
        if existing_dedicated:
            pid = existing_dedicated[0]['project_id']
            reused = True
            log('public-api init: reusing existing dedicated project %s' % pid)
        else:
            pid = PROJECT_PREFIX + secrets.token_hex(4)
            log('public-api init: creating free GCP quota project %s' % pid)
            r_create = base_session.post(
                CRM_API_BASE + '/v1/projects',
                headers={'Accept': 'application/json', 'Content-Type': 'application/json'},
                json={'projectId': pid, 'name': 'Colab CLI Public API'},
                timeout=30.0,
            )
            if not getattr(r_create, 'ok', False):
                err_txt = getattr(r_create, 'text', '') or ''
                msg = getattr(r_create, 'reason', '') or ('HTTP %s' % getattr(r_create, 'status_code', ''))
                try:
                    em = (json.loads(err_txt).get('error') or {}).get('message')
                    if em:
                        msg = em
                except Exception:
                    pass
                avail = [p['project_id'] for p in projects[:5]]
                hint = ('（可尝试填已有项目 ID：%s）' % ', '.join(avail)) if avail else ''
                raise RuntimeError('自动创建免费 GCP 项目失败：%s%s' % (msg, hint))
            op_create = json.loads(r_create.text) if (r_create.text or '').strip() else {}
            if not op_create.get('done') and op_create.get('name'):
                op_create = _poll_gcp_operation(
                    base_session, CRM_API_BASE, op_create['name'], timeout_s=60.0, sleep_fn=sleep_fn, clock_fn=clock_fn
                )
            if isinstance(op_create.get('error'), dict) and op_create['error']:
                raise RuntimeError('创建 GCP 项目失败：%s' % op_create['error'].get('message', op_create['error']))
            created = True
            # Brief propagation pause for freshly created GCP project before enabling Service Usage
            sleep_fn(2.0)

    # Enable BOTH serviceusage.googleapis.com and colaboratory.googleapis.com on the project.
    # Google's x-goog-user-project quota check requires serviceusage.googleapis.com to be enabled
    # on the quota project in addition to colaboratory.googleapis.com!
    for svc_name in ('serviceusage.googleapis.com', COLAB_SERVICE_NAME):
        ensure_service_enabled(base_session, pid, svc_name, sleep_fn=sleep_fn, clock_fn=clock_fn)

    scoped_sess = _build_scoped_session(base_session, pid)

    # Verify read-only GET /v1beta/runtimes (retry briefly for API enablement propagation)
    probe_res = None
    for attempt in range(5):
        r_chk = scoped_sess.get(
            PUBLIC_API_BASE + '/v1beta/runtimes',
            headers={
                'Accept': 'application/json',
                'X-Colab-Client-Agent': CLIENT_AGENT,
                'x-goog-user-project': pid,
            },
            timeout=15.0,
        )
        if getattr(r_chk, 'ok', False):
            data = json.loads(r_chk.text) if (r_chk.text or '').strip() else {}
            probe_res = {
                'configured': True,
                'enabled': True,
                'ready': True,
                'quota_project': pid,
                'http_status': int(getattr(r_chk, 'status_code', 200)),
                'runtimes_count': len(data.get('runtimes') or []),
                'error': '',
            }
            break
        err_txt = getattr(r_chk, 'text', '') or ''
        p_err = getattr(r_chk, 'reason', '') or ('HTTP %s' % getattr(r_chk, 'status_code', ''))
        try:
            em = (json.loads(err_txt).get('error') or {}).get('message')
            if em:
                p_err = em
        except Exception:
            pass
        probe_res = {
            'configured': True,
            'enabled': True,
            'ready': False,
            'quota_project': pid,
            'http_status': int(getattr(r_chk, 'status_code', 0) or 0),
            'runtimes_count': None,
            'error': p_err,
        }
        if attempt < 4:
            sleep_fn(3.0)

    if not probe_res.get('ready'):
        raise RuntimeError(
            '项目 %s 已启用 %s，但只读验通仍失败 (HTTP %s)：%s'
            % (pid, COLAB_SERVICE_NAME, probe_res.get('http_status'), probe_res.get('error'))
        )

    acct = resolve_account_email(
        creds=creds,
        session=base_session,
        account_email=account_email,
        allow_userinfo=True,
    )
    save_public_api_config(
        quota_project=pid,
        enabled=True,
        public_api_supported=True,
        config_path=config_path,
        cli_settings_path=cli_settings_path,
        account_email=acct,
    )
    action_txt = '已自动创建免费 GCP 配额项目' if created else '已绑定免费 GCP 配额项目'
    return {
        'ok': True,
        'quota_project': pid,
        'created': created,
        'reused': reused,
        'verified': True,
        'runtimes_count': probe_res.get('runtimes_count', 0),
        'public_api': probe_res,
        'message': '%s %s 并启用 Colab Public API，只读连通验通 (HTTP 200)。' % (action_txt, pid),
    }


def ensure_service_enabled(base_session, project_id, service_name, sleep_fn=time.sleep, clock_fn=time.time):
    """Enable a free Google API service (e.g. colaboratory.googleapis.com / drive.googleapis.com) on a GCP project."""
    pid = validate_project_id(project_id)
    scoped_sess = _build_scoped_session(base_session, pid)
    base_hdrs = {'Accept': 'application/json', 'Content-Type': 'application/json'}
    scoped_hdrs = {'Accept': 'application/json', 'Content-Type': 'application/json', 'x-goog-user-project': pid}
    enable_url = '%s/v1/projects/%s/services/%s:enable' % (SERVICE_USAGE_BASE, pid, service_name)
    last_en_err = ''
    use_scoped_for_enable = False
    for attempt in range(8):
        cur_sess = scoped_sess if use_scoped_for_enable else base_session
        cur_hdrs = scoped_hdrs if use_scoped_for_enable else base_hdrs
        r_en = cur_sess.post(enable_url, headers=cur_hdrs, json={}, timeout=30.0)
        if getattr(r_en, 'ok', False):
            op_en = json.loads(r_en.text) if (r_en.text or '').strip() else {}
            if not op_en.get('done') and op_en.get('name'):
                op_en = _poll_gcp_operation(
                    cur_sess,
                    SERVICE_USAGE_BASE,
                    op_en['name'],
                    headers={'Accept': 'application/json', **({'x-goog-user-project': pid} if use_scoped_for_enable else {})},
                    timeout_s=60.0,
                    sleep_fn=sleep_fn,
                    clock_fn=clock_fn,
                )
            if isinstance(op_en.get('error'), dict) and op_en['error']:
                last_en_err = str(op_en['error'].get('message') or op_en['error'])
            else:
                return True
        else:
            err_txt = getattr(r_en, 'text', '') or ''
            last_en_err = getattr(r_en, 'reason', '') or ('HTTP %s' % getattr(r_en, 'status_code', ''))
            try:
                em = (json.loads(err_txt).get('error') or {}).get('message')
                if em:
                    last_en_err = em
            except Exception:
                pass
            if (not use_scoped_for_enable) and ('quota project' in last_en_err.lower() or 'x-goog-user-project' in last_en_err.lower()):
                use_scoped_for_enable = True
                continue
        if attempt < 7:
            sleep_fn(3.0)
    raise RuntimeError(
        '项目 %s 启用 %s 失败：%s（也可在 Google Cloud Console 手动启用后重试）'
        % (pid, service_name, last_en_err)
    )


def wrap_state_for_public_api(
    state_obj,
    config_path=None,
    cli_settings_path=None,
    require_public_api=True,
    log_fn=None,
    account_email='',
):
    """Wrap `colab_cli.common.state` so `.client` uses PublicApiClient when configured.

    Reads disk config BEFORE touching the lazy `state_obj.client` property so logged-out
    subprocesses never trigger colab-cli's interactive OAuth `input()` prompt.
    When `require_public_api=True` and `LLM_COLAB_ALLOW_LEGACY_ASSIGN != '1'`, raises a clear
    RuntimeError if no free GCP quota project is configured yet (or if the persisted project
    belongs to a different Google account), preventing silent fallback into the broken
    30s-timeout legacy `/tun/m/assign` HTTP 503 path and cross-account 403 USER_PROJECT_DENIED.
    """
    allow_legacy = os.environ.get('LLM_COLAB_ALLOW_LEGACY_ASSIGN', '').strip() == '1'
    raw_cfg = load_public_api_config(
        config_path=config_path,
        cli_settings_path=cli_settings_path,
    )
    has_any_project = bool(raw_cfg.get('quota_project') or raw_cfg.get('account_projects'))
    if (not raw_cfg.get('enabled', True)) or (not has_any_project):
        if require_public_api and not allow_legacy:
            raise RuntimeError(
                'Colab Public API 尚未初始化免费 GCP 配额项目（已拦截旧 /tun/m/assign 30s-503 通道）。'
                '请在控制台「密钥 → Google Colab CLI 账号授权」点击「一键开通 Public API」完成免费配置。'
            )
        return state_obj, False

    if not _state_has_ready_credentials(state_obj):
        if require_public_api and not allow_legacy:
            raise RuntimeError(
                '当前未检测到本地 Google Colab 登录凭据（已阻止交互式阻塞登录）。'
                '请在控制台「密钥 → Google Colab CLI 账号授权」完成 Google 登录后再申请 G4。'
            )
        return state_obj, False

    base_client = state_obj.client
    base_session = getattr(base_client, 'session', None)
    base_creds = getattr(base_session, 'credentials', None)
    has_account_scope = bool(raw_cfg.get('account_email') or raw_cfg.get('account_projects'))
    acct = resolve_account_email(
        creds=base_creds,
        session=base_session,
        account_email=account_email,
        allow_userinfo=has_account_scope,
    )
    cfg = (
        load_public_api_config(
            config_path=config_path,
            cli_settings_path=cli_settings_path,
            account_email=acct,
        )
        if acct
        else raw_cfg
    )
    qp = str(cfg.get('quota_project') or '').strip()
    if not qp or not cfg.get('enabled', True):
        if require_public_api and not allow_legacy:
            if cfg.get('account_mismatch'):
                raise RuntimeError(
                    '当前登录的 Google 账号尚未绑定自己的免费 GCP 配额项目（本机配置属于其他账号）。'
                    '请在控制台「密钥 → Google Colab CLI 账号授权」点击「一键开通 Public API」为当前账号完成免费配置。'
                )
            raise RuntimeError(
                'Colab Public API 尚未初始化免费 GCP 配额项目（已拦截旧 /tun/m/assign 30s-503 通道）。'
                '请在控制台「密钥 → Google Colab CLI 账号授权」点击「一键开通 Public API」完成免费配置。'
            )
        return state_obj, False

    pub_client = PublicApiClient(
        session=base_session,
        quota_project=qp,
        legacy_client=base_client,
        log_fn=log_fn,
    )
    state_obj._client = pub_client
    return state_obj, True
