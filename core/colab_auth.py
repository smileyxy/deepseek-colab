"""Non-blocking Google Colab CLI authentication manager (status, OAuth2 remote code flow, logout, install).

Runs google-colab-cli OAuth2 operations inside the CLI's own Python interpreter via
JSON stdin/stdout subprocesses so the main desktop/gateway process stays stdlib-only
and never hangs waiting on interactive TTY `input()` prompts.
"""
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser

from . import allocator as g4_allocator
from . import time_utils

CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
FLOW_TTL_S = 900.0
STATUS_CACHE_TTL_S = 30.0


def _win_no_window_flags():
    return CREATE_NO_WINDOW if os.name == 'nt' else 0


def decode_id_token_email(id_token):
    """Best-effort extract email from a JWT id_token payload without network calls."""
    tok = str(id_token or '').strip()
    parts = tok.split('.')
    if len(parts) < 2:
        return ''
    try:
        payload = parts[1]
        payload += '=' * (-len(payload) % 4)
        raw = base64.urlsafe_b64decode(payload.encode('ascii'))
        obj = json.loads(raw.decode('utf-8', 'replace'))
        return str(obj.get('email') or '').strip()
    except Exception:
        return ''


def _default_colab_exe():
    exe = shutil.which('colab')
    if exe:
        return exe
    home_bin = os.path.join(os.path.expanduser('~'), '.local', 'bin')
    cand = os.path.join(home_bin, 'colab.exe' if os.name == 'nt' else 'colab')
    return cand if os.path.exists(cand) else None


def _run_py_json(colab_py, code, payload=None, timeout=45):
    """Execute short helper code in colab_py, passing JSON on stdin and parsing last JSON line."""
    env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    stdin_text = json.dumps(payload or {}, ensure_ascii=False)
    proc = subprocess.run(
        [colab_py, '-u', '-c', code],
        input=stdin_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=timeout,
        env=env,
        creationflags=_win_no_window_flags(),
    )
    out = (proc.stdout or '').strip()
    err = (proc.stderr or '').strip()
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith('COLAB_AUTH_JSON='):
            return json.loads(line[len('COLAB_AUTH_JSON='):])
    raise RuntimeError(
        'colab_auth helper failed (rc=%s): %s' % (proc.returncode, (err or out)[-300:])
    )


_STATUS_HELPER_CODE = r"""
import base64, json, os, sys
from importlib import resources
req = json.loads(sys.stdin.read() or '{}')
verify_remote = bool(req.get('verify_remote', True))

def _jwt_email(tok):
    parts = str(tok or '').split('.')
    if len(parts) < 2:
        return ''
    try:
        p = parts[1] + '=' * (-len(parts[1]) % 4)
        return str(json.loads(base64.urlsafe_b64decode(p.encode('ascii')).decode('utf-8', 'replace')).get('email') or '')
    except Exception:
        return ''

res = {
    'logged_in': False,
    'state': 'logged_out',
    'email': '',
    'balance': None,
    'eligible_gpus': [],
    'has_g4': False,
    'error': '',
}
try:
    from colab_cli import auth as cauth
    from colab_cli.client import Client, Prod
    from google.auth.transport.requests import Request, AuthorizedSession
    from google.oauth2.credentials import Credentials

    creds = None
    raw_tok = None
    try:
        raw_tok = cauth._get_token_from_keyring()
    except Exception as exc:
        res['error'] = '读取凭据库失败: %s' % exc
    if raw_tok:
        try:
            tok_obj = json.loads(raw_tok)
            res['email'] = _jwt_email(tok_obj.get('id_token')) or str(tok_obj.get('account') or '')
            creds = Credentials.from_authorized_user_info(tok_obj, cauth.PUBLIC_SCOPES)
        except Exception as exc:
            res['state'] = 'expired'
            res['error'] = '本地凭据格式损坏: %s' % exc
            creds = None
    elif os.path.exists(cauth.LEGACY_TOKEN_PATH):
        try:
            with open(cauth.LEGACY_TOKEN_PATH, 'r', encoding='utf-8') as f:
                tok_obj = json.load(f)
            res['email'] = _jwt_email(tok_obj.get('id_token')) or str(tok_obj.get('account') or '')
            creds = Credentials.from_authorized_user_info(tok_obj, cauth.PUBLIC_SCOPES)
        except Exception as exc:
            res['state'] = 'expired'
            res['error'] = '旧版凭据读取失败: %s' % exc
            creds = None

    if creds is None:
        print('COLAB_AUTH_JSON=' + json.dumps(res, ensure_ascii=False))
        sys.exit(0)

    if not creds.valid:
        if creds.expired and creds.refresh_token:
            try:
                creds.refresh(Request())
                if getattr(creds, 'id_token', None) and not res['email']:
                    res['email'] = _jwt_email(creds.id_token)
                try:
                    cauth._save_token_to_keyring(creds.to_json())
                except Exception:
                    pass
            except Exception as exc:
                res['state'] = 'expired'
                res['error'] = '登录授权已过期或被撤销，请重新登录 (%s)' % type(exc).__name__
                print('COLAB_AUTH_JSON=' + json.dumps(res, ensure_ascii=False))
                sys.exit(0)
        else:
            res['state'] = 'expired'
            res['error'] = '登录凭证已失效，请重新登录'
            print('COLAB_AUTH_JSON=' + json.dumps(res, ensure_ascii=False))
            sys.exit(0)

    if getattr(creds, 'id_token', None) and not res['email']:
        res['email'] = _jwt_email(creds.id_token)

    if verify_remote:
        sess = AuthorizedSession(creds)
        if not res['email']:
            try:
                ur = sess.get('https://www.googleapis.com/oauth2/v3/userinfo', timeout=10)
                if ur.ok:
                    res['email'] = str((ur.json() or {}).get('email') or '')
            except Exception:
                pass
        client = Client(Prod(), sess)
        try:
            info = client.get_consumption_user_info()
            bal = float(getattr(info, 'paid_compute_units_balance', 0.0))
            gpus = list(getattr(info, 'eligible_gpus', None) or [])
            # Also inspect raw ccu-info if wrapper omitted eligibleGpus
            if not gpus:
                try:
                    rr = sess.get(
                        'https://colab.research.google.com/tun/m/ccu-info',
                        params={'authuser': '0'},
                        headers={'Accept': 'application/json', 'X-Colab-Client-Agent': 'colab-cli'},
                        timeout=15,
                    )
                    if rr.ok:
                        txt = rr.text[5:] if rr.text.startswith(")]}'\n") else rr.text
                        j = json.loads(txt)
                        gpus = list(j.get('eligibleGpus') or [])
                except Exception:
                    pass
            res['logged_in'] = True
            res['state'] = 'authenticated'
            res['balance'] = bal
            res['eligible_gpus'] = gpus
            res['has_g4'] = any(str(g).upper() == 'G4' for g in gpus) if gpus else True
            res['error'] = ''
        except Exception as exc:
            status_code = getattr(getattr(exc, 'response', None), 'status_code', None)
            if status_code in (401, 403):
                res['state'] = 'expired'
                res['error'] = 'Colab 拒绝访问 (HTTP %s)，请重新授权登录' % status_code
            else:
                res['logged_in'] = True
                res['state'] = 'authenticated'
                res['error'] = '凭据有效，但拉取余额暂时失败 (%s)' % type(exc).__name__
    else:
        res['logged_in'] = True
        res['state'] = 'authenticated'
except Exception as exc:
    res['state'] = 'error'
    res['error'] = str(exc)

print('COLAB_AUTH_JSON=' + json.dumps(res, ensure_ascii=False))
"""


_START_FLOW_HELPER_CODE = r"""
import json, os, sys
from importlib import resources
req = json.loads(sys.stdin.read() or '{}')
config_path = os.path.expanduser(req.get('client_oauth_config') or '~/.colab-cli-oauth-config.json')

from colab_cli import auth as cauth
from google_auth_oauthlib.flow import InstalledAppFlow

client_config = None
if os.path.exists(config_path):
    with open(config_path, 'r', encoding='utf-8') as f:
        client_config = json.load(f)
else:
    config_resource = resources.files('colab_cli').joinpath('oauth_config.json')
    if config_resource.is_file():
        client_config = json.loads(config_resource.read_text(encoding='utf-8'))

if not client_config:
    raise RuntimeError('未找到 colab-cli OAuth 客户端配置')

flow = InstalledAppFlow.from_client_config(client_config, cauth.PUBLIC_SCOPES)
flow.redirect_uri = cauth.REMOTE_REDIRECT_URI
auth_url, state = flow.authorization_url(prompt='consent', token_usage='remote')
out = {
    'ok': True,
    'auth_url': auth_url,
    'state': state,
    'code_verifier': getattr(flow, 'code_verifier', '') or '',
}
print('COLAB_AUTH_JSON=' + json.dumps(out, ensure_ascii=False))
"""


_COMPLETE_FLOW_HELPER_CODE = r"""
import base64, json, os, sys
from importlib import resources
req = json.loads(sys.stdin.read() or '{}')
code = str(req.get('code') or '').strip()
code_verifier = str(req.get('code_verifier') or '').strip()
config_path = os.path.expanduser(req.get('client_oauth_config') or '~/.colab-cli-oauth-config.json')

from colab_cli import auth as cauth
from google_auth_oauthlib.flow import InstalledAppFlow

client_config = None
if os.path.exists(config_path):
    with open(config_path, 'r', encoding='utf-8') as f:
        client_config = json.load(f)
else:
    config_resource = resources.files('colab_cli').joinpath('oauth_config.json')
    if config_resource.is_file():
        client_config = json.loads(config_resource.read_text(encoding='utf-8'))

if not client_config:
    raise RuntimeError('未找到 colab-cli OAuth 客户端配置')

flow = InstalledAppFlow.from_client_config(client_config, cauth.PUBLIC_SCOPES)
flow.redirect_uri = cauth.REMOTE_REDIRECT_URI
if code_verifier:
    flow.code_verifier = code_verifier

try:
    flow.fetch_token(code=code)
except Exception as exc:
    msg = str(exc)
    if 'invalid_grant' in msg.lower():
        msg = '授权码无效或已过期，请重新点击「打开 Google 授权页」获取新的授权码'
    print('COLAB_AUTH_JSON=' + json.dumps({'ok': False, 'error': msg}, ensure_ascii=False))
    sys.exit(0)

creds = flow.credentials
cauth._save_token_to_keyring(creds.to_json())
try:
    cauth._remove_legacy_token()
except Exception:
    pass

email = ''
if getattr(creds, 'id_token', None):
    parts = str(creds.id_token).split('.')
    if len(parts) >= 2:
        try:
            p = parts[1] + '=' * (-len(parts[1]) % 4)
            email = str(json.loads(base64.urlsafe_b64decode(p.encode('ascii')).decode('utf-8', 'replace')).get('email') or '')
        except Exception:
            pass

print('COLAB_AUTH_JSON=' + json.dumps({'ok': True, 'email': email}, ensure_ascii=False))
"""


_LOGOUT_HELPER_CODE = r"""
import json, os, sys
import keyring
from colab_cli import auth as cauth

deleted = False
try:
    keyring.delete_password(cauth.KEYRING_SERVICE_NAME, cauth.KEYRING_USERNAME)
    deleted = True
except Exception:
    pass
if os.path.exists(cauth.LEGACY_TOKEN_PATH):
    try:
        os.remove(cauth.LEGACY_TOKEN_PATH)
        deleted = True
    except OSError:
        pass
print('COLAB_AUTH_JSON=' + json.dumps({'ok': True, 'deleted': deleted}, ensure_ascii=False))
"""


class ColabAuthManager:
    """Thread-safe controller for Colab CLI presence, non-blocking OAuth2 sign-in, and status caching."""

    def __init__(
        self,
        colab_exe_fn=None,
        find_python_fn=None,
        install_fn=None,
        on_authenticated=None,
        on_installed=None,
        open_browser_fn=None,
        log_fn=None,
        py_runner_fn=None,
    ):
        self._colab_exe_fn = colab_exe_fn or _default_colab_exe
        self._find_python_fn = find_python_fn or g4_allocator.find_colab_python
        self._install_fn = install_fn
        self._on_authenticated = on_authenticated or (lambda bal: None)
        self._on_installed = on_installed or (lambda: None)
        self._open_browser_fn = open_browser_fn or webbrowser.open
        self._log_fn = log_fn or (lambda msg: None)
        self._py_runner_fn = py_runner_fn or _run_py_json

        self._lock = threading.RLock()
        self._pending_flow = None  # {'flow_id', 'auth_url', 'code_verifier', 'created_at'}
        self._installing = False
        self._install_error = ''
        self._refreshing = False
        self._last_checked_ts = 0.0
        self._status = {
            'cli_installed': False,
            'logged_in': False,
            'state': 'checking',
            'email': '',
            'balance': None,
            'eligible_gpus': [],
            'has_g4': False,
            'colab_exe': '',
            'checked_at': '',
            'error': '',
            'installing': False,
            'install_error': '',
            'pending_flow': False,
        }

    def _resolve_colab_env(self):
        exe = self._colab_exe_fn()
        py = self._find_python_fn(exe)
        return exe or '', py or ''

    def get_cached_status(self):
        """Return immediately without blocking on subprocesses or network (safe for SSE ticks)."""
        with self._lock:
            out = dict(self._status)
            out['installing'] = self._installing
            out['install_error'] = self._install_error
            out['pending_flow'] = self._has_valid_flow_locked()
            return out

    def _has_valid_flow_locked(self):
        pf = self._pending_flow
        return bool(pf and (time.time() - float(pf.get('created_at', 0.0)) < FLOW_TTL_S))

    def refresh_async(self, force=False):
        with self._lock:
            if self._refreshing:
                return False
            if not force and self._last_checked_ts > 0 and (time.time() - self._last_checked_ts) < STATUS_CACHE_TTL_S:
                return False
            self._refreshing = True

        def _worker():
            try:
                self.check_status(force=True, verify_remote=True)
            except Exception as exc:
                self._log_fn('colab_auth refresh error: %r' % exc)
            finally:
                with self._lock:
                    self._refreshing = False

        threading.Thread(target=_worker, daemon=True).start()
        return True

    def check_status(self, force=False, verify_remote=True):
        """Synchronously inspect CLI presence and OAuth2 token validity without blocking on stdin."""
        with self._lock:
            if (
                not force
                and self._last_checked_ts > 0
                and (time.time() - self._last_checked_ts) < STATUS_CACHE_TTL_S
                and self._status.get('state') != 'checking'
            ):
                return self.get_cached_status()

        exe, colab_py = self._resolve_colab_env()
        checked_at = time_utils.format_beijing()
        if not colab_py:
            snap = {
                'cli_installed': False,
                'logged_in': False,
                'state': 'missing_cli',
                'email': '',
                'balance': None,
                'eligible_gpus': [],
                'has_g4': False,
                'colab_exe': exe,
                'checked_at': checked_at,
                'error': '未检测到 google-colab-cli，请先一键安装后再登录 Google 账号',
            }
            with self._lock:
                self._status.update(snap)
                self._last_checked_ts = time.time()
            return self.get_cached_status()

        try:
            data = self._py_runner_fn(
                colab_py,
                _STATUS_HELPER_CODE,
                {'verify_remote': bool(verify_remote)},
                timeout=35,
            )
        except Exception as exc:
            data = {
                'logged_in': False,
                'state': 'error',
                'email': '',
                'balance': None,
                'eligible_gpus': [],
                'has_g4': False,
                'error': '检测 Colab CLI 登录状态失败：%s' % exc,
            }

        snap = {
            'cli_installed': True,
            'logged_in': bool(data.get('logged_in')),
            'state': str(data.get('state') or ('authenticated' if data.get('logged_in') else 'logged_out')),
            'email': str(data.get('email') or ''),
            'balance': data.get('balance'),
            'eligible_gpus': list(data.get('eligible_gpus') or []),
            'has_g4': bool(data.get('has_g4')),
            'colab_exe': exe,
            'checked_at': checked_at,
            'error': str(data.get('error') or ''),
        }
        with self._lock:
            self._status.update(snap)
            self._last_checked_ts = time.time()
        if snap['logged_in'] and snap['balance'] is not None:
            try:
                self._on_authenticated(float(snap['balance']))
            except Exception:
                pass
        return self.get_cached_status()

    def start_login(self, open_browser=False):
        """Generate a Google OAuth2 authorization URL with PKCE verifier saved in memory."""
        exe, colab_py = self._resolve_colab_env()
        if not colab_py:
            raise ValueError('未检测到 google-colab-cli，请先点击「一键安装 Colab CLI」')
        data = self._py_runner_fn(colab_py, _START_FLOW_HELPER_CODE, {}, timeout=25)
        auth_url = str(data.get('auth_url') or '').strip()
        if not auth_url:
            raise RuntimeError('未能生成 Google OAuth2 授权链接')
        flow_id = 'caf_' + secrets.token_hex(6)
        with self._lock:
            self._pending_flow = {
                'flow_id': flow_id,
                'auth_url': auth_url,
                'code_verifier': str(data.get('code_verifier') or ''),
                'created_at': time.time(),
            }
        opened = False
        if open_browser:
            try:
                opened = bool(self._open_browser_fn(auth_url))
            except Exception:
                opened = False
        return {
            'ok': True,
            'flow_id': flow_id,
            'auth_url': auth_url,
            'browser_opened': opened,
        }

    def complete_login(self, code, flow_id=''):
        """Exchange the pasted authorization code for OAuth2 tokens and persist to OS/file keyring."""
        clean_code = str(code or '').strip()
        if not clean_code:
            raise ValueError('请先粘贴 Google 授权页面显示的授权码')
        if any(ch.isspace() for ch in clean_code):
            clean_code = clean_code.split()[0]

        with self._lock:
            pf = self._pending_flow
            if not self._has_valid_flow_locked():
                raise ValueError('当前授权会话已过期，请重新点击「打开 Google 授权页」')
            if flow_id and pf.get('flow_id') != flow_id:
                raise ValueError('授权会话不匹配，请使用最新打开的授权页重试')
            verifier = str(pf.get('code_verifier') or '')

        exe, colab_py = self._resolve_colab_env()
        if not colab_py:
            raise ValueError('未检测到 google-colab-cli，请先安装')

        res = self._py_runner_fn(
            colab_py,
            _COMPLETE_FLOW_HELPER_CODE,
            {'code': clean_code, 'code_verifier': verifier},
            timeout=45,
        )
        if not res.get('ok'):
            raise ValueError(str(res.get('error') or '授权码校验失败，请重试'))

        with self._lock:
            self._pending_flow = None
            self._last_checked_ts = 0.0

        status = self.check_status(force=True, verify_remote=True)
        self._log_fn('colab_auth: OAuth2 sign-in completed (%s)' % (status.get('email') or 'account'))
        return {'ok': True, 'status': status}

    def logout(self):
        """Remove cached OAuth2 token from OS/file keyring and mark status logged_out."""
        exe, colab_py = self._resolve_colab_env()
        if colab_py:
            try:
                self._py_runner_fn(colab_py, _LOGOUT_HELPER_CODE, {}, timeout=20)
            except Exception as exc:
                self._log_fn('colab_auth logout warn: %r' % exc)
        with self._lock:
            self._pending_flow = None
            self._last_checked_ts = time.time()
            self._status.update({
                'cli_installed': bool(colab_py),
                'logged_in': False,
                'state': 'logged_out' if colab_py else 'missing_cli',
                'email': '',
                'balance': None,
                'eligible_gpus': [],
                'has_g4': False,
                'colab_exe': exe,
                'checked_at': time_utils.format_beijing(),
                'error': '',
            })
        return {'ok': True, 'status': self.get_cached_status()}

    def start_install_async(self):
        """Kick off non-interactive google-colab-cli installation in a background thread."""
        if not self._install_fn:
            raise ValueError('当前环境不支持自动安装，请在终端执行 uv tool install google-colab-cli==0.7.5')
        with self._lock:
            if self._installing:
                return {'ok': True, 'installing': True, 'status': self.get_cached_status()}
            self._installing = True
            self._install_error = ''

        def _worker():
            err_msg = ''
            try:
                ok = bool(self._install_fn())
                if ok:
                    try:
                        self._on_installed()
                    except Exception:
                        pass
                else:
                    err_msg = '自动安装 google-colab-cli 失败，请检查网络或在终端手动运行 uv tool install google-colab-cli==0.7.5'
            except Exception as exc:
                err_msg = '安装异常：%s' % exc
            finally:
                with self._lock:
                    self._installing = False
                    self._install_error = err_msg
                    self._last_checked_ts = 0.0
                self.check_status(force=True, verify_remote=True)

        threading.Thread(target=_worker, daemon=True).start()
        return {'ok': True, 'installing': True, 'status': self.get_cached_status()}
