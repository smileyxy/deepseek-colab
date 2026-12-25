"""Cold-start acceleration helpers: read-only HF_TOKEN private storage and llama.cpp build cache URL/status."""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from vm import models as vm_models

HF_TOKEN_FILE_NAME = 'hf_token'
_GDRIVE_FILE_D_RE = re.compile(r'/file/d/([A-Za-z0-9_-]{10,})')
_GDRIVE_ID_RE = re.compile(r'^[A-Za-z0-9_-]{10,}$')
_HF_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{8,256}$')


def mask_secret_value(raw):
    s = (raw or '').strip()
    if not s:
        return ''
    if len(s) <= 10:
        return s[:3] + '...' + s[-2:]
    return s[:6] + '...' + s[-4:]


def hf_token_path(state_dir):
    return os.path.join(state_dir, HF_TOKEN_FILE_NAME)


def _read_private_token(path):
    if not path or not os.path.isfile(path):
        return ''
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return ''


def get_hf_token(state_dir):
    """Return (token, source) where source is 'env', 'file', or 'none'. Explicit env always wins."""
    env_tok = (os.environ.get('HF_TOKEN') or '').strip()
    if env_tok:
        return env_tok, 'env'
    file_tok = _read_private_token(hf_token_path(state_dir))
    if file_tok:
        return file_tok, 'file'
    return '', 'none'


def save_hf_token(state_dir, raw_token):
    """Persist or clear local 0600 HF_TOKEN file under state_dir (never stored in settings.json)."""
    tok = (raw_token or '').strip()
    path = hf_token_path(state_dir)
    if not tok:
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass
        return hf_token_status(state_dir)
    if not _HF_TOKEN_RE.match(tok):
        raise ValueError('HF_TOKEN 格式无效：不能包含空格或换行，通常以 hf_ 开头')
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write((tok + '\n').encode('utf-8'))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return hf_token_status(state_dir)


def hf_token_status(state_dir):
    """Return safe, masked status dict for UI display (never includes raw token)."""
    tok, source = get_hf_token(state_dir)
    file_tok = _read_private_token(hf_token_path(state_dir))
    return {
        'configured': bool(tok),
        'source': source,
        'masked': mask_secret_value(tok),
        'file_configured': bool(file_tok),
    }


def test_hf_token(candidate_token='', state_dir=None, timeout=12, urlopen_fn=None):
    """Verify an HF token against Hugging Face whoami-v2 without leaking the token."""
    tok = (candidate_token or '').strip()
    if not tok and state_dir:
        tok, _ = get_hf_token(state_dir)
    if not tok:
        return {'ok': False, 'message': '请先输入或保存只读 HF_TOKEN 再测试'}
    if not _HF_TOKEN_RE.match(tok):
        return {'ok': False, 'message': 'HF_TOKEN 格式无效，请检查是否包含多余空格'}

    opener = urlopen_fn or urllib.request.urlopen
    req = urllib.request.Request(
        'https://huggingface.co/api/whoami-v2',
        headers={
            'Authorization': 'Bearer ' + tok,
            'User-Agent': 'deepseek-colab/1.0',
            'Accept': 'application/json',
        },
    )
    try:
        with opener(req, timeout=timeout) as resp:
            raw = resp.read(65536).decode('utf-8', 'replace')
        data = json.loads(raw)
        username = str(data.get('name') or data.get('fullname') or 'unknown')
        role = str((((data.get('auth') or {}).get('accessToken') or {}).get('role')) or '')
        if role == 'write':
            msg = '连通成功（账号：%s），检测到写权限 Token，建议换用只读（Read）Token 更安全' % username
        elif role:
            msg = '连通成功（账号：%s · 权限：%s），开机下载将自动防限流' % (username, role)
        else:
            msg = '连通成功（账号：%s），开机下载将自动防限流' % username
        return {'ok': True, 'username': username, 'role': role or 'read', 'message': msg}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {'ok': False, 'message': 'Token 无效或已失效（HTTP %d）' % exc.code}
        return {'ok': False, 'message': 'Hugging Face 接口返回 HTTP %d' % exc.code}
    except Exception as exc:
        return {'ok': False, 'message': '无法连接 Hugging Face（%s）' % type(exc).__name__}


def normalize_cache_url(raw_url, allow_http_local=False):
    """Validate and normalize an optional remote llama.cpp build cache URL.

    Automatically rewrites Google Drive share links into direct download URLs.
    Returns (direct_url, kind) where kind is '', 'gdrive', or 'https'.
    """
    s = (raw_url or '').strip()
    if not s:
        return '', ''
    if any(ch.isspace() for ch in s) or "'" in s or '"' in s:
        raise ValueError('云端缓存链接不能包含空格或引号')
    parsed = urllib.parse.urlparse(s)
    scheme = (parsed.scheme or '').lower()
    host = (parsed.hostname or '').lower()
    if scheme != 'https':
        if not (allow_http_local and scheme == 'http' and host in ('127.0.0.1', 'localhost')):
            raise ValueError('云端缓存链接必须使用 https:// 地址')
    if not host:
        raise ValueError('云端缓存链接缺少有效域名')

    if host in ('drive.google.com', 'drive.usercontent.google.com', 'docs.google.com'):
        file_id = ''
        m = _GDRIVE_FILE_D_RE.search(parsed.path or '')
        if m:
            file_id = m.group(1)
        else:
            qs = urllib.parse.parse_qs(parsed.query or '')
            cand = (qs.get('id') or [''])[0].strip()
            if _GDRIVE_ID_RE.match(cand):
                file_id = cand
        if not file_id:
            raise ValueError('未能从 Google 云盘链接提取文件 ID，请粘贴完整的文件分享链接')
        direct = 'https://drive.usercontent.google.com/download?id=%s&export=download&confirm=t' % file_id
        return direct, 'gdrive'

    return s, 'https'


def test_cache_url(raw_url, timeout=15, urlopen_fn=None, allow_http_local=False):
    """Probe a remote cache URL by reading only the first 32 bytes to verify reachability & gzip magic."""
    try:
        direct_url, kind = normalize_cache_url(raw_url, allow_http_local=allow_http_local)
    except ValueError as exc:
        return {'ok': False, 'kind': '', 'resolved_url': '', 'size_bytes': 0, 'message': str(exc)}
    if not direct_url:
        return {'ok': False, 'kind': '', 'resolved_url': '', 'size_bytes': 0, 'message': '请先输入云端缓存链接再测试'}

    opener = urlopen_fn or urllib.request.urlopen
    req = urllib.request.Request(
        direct_url,
        headers={
            'Range': 'bytes=0-31',
            'User-Agent': 'deepseek-colab/1.0',
        },
    )
    try:
        with opener(req, timeout=timeout) as resp:
            head = resp.read(32)
            hdrs = getattr(resp, 'headers', None) or {}
            cr = hdrs.get('Content-Range', '') if hasattr(hdrs, 'get') else ''
            cl = hdrs.get('Content-Length', '') if hasattr(hdrs, 'get') else ''
            size_bytes = 0
            if '/' in cr:
                tail = cr.rsplit('/', 1)[-1].strip()
                if tail.isdigit():
                    size_bytes = int(tail)
            elif str(cl).isdigit():
                size_bytes = int(cl)
    except urllib.error.HTTPError as exc:
        return {
            'ok': False,
            'kind': kind,
            'resolved_url': direct_url,
            'size_bytes': 0,
            'message': '链接访问失败（HTTP %d），请确认文件存在且公开可读' % exc.code,
        }
    except Exception as exc:
        return {
            'ok': False,
            'kind': kind,
            'resolved_url': direct_url,
            'size_bytes': 0,
            'message': '链接检测失败（%s）' % type(exc).__name__,
        }

    if len(head) >= 2 and head[:2] == b'\x1f\x8b':
        size_txt = (' · 约 %.1f MB' % (size_bytes / (1024 * 1024))) if size_bytes > 0 else ''
        src_txt = 'Google 云盘直链' if kind == 'gdrive' else 'HTTPS 直链'
        return {
            'ok': True,
            'kind': kind,
            'resolved_url': direct_url,
            'size_bytes': size_bytes,
            'message': '%s校验通过（有效 .tgz 压缩包%s）' % (src_txt, size_txt),
        }

    low = head.lstrip().lower()
    if low.startswith(b'<!doctype') or low.startswith(b'<html'):
        hint = '（Google 云盘请确认权限为「知道链接的任何人可查看」）' if kind == 'gdrive' else ''
        msg = '链接返回了网页而非 .tgz 文件%s' % hint
    else:
        msg = '下载内容不是有效的 .tgz（gzip）压缩包，请确认指向 llama-b11963-sm120.tgz'
    return {
        'ok': False,
        'kind': kind,
        'resolved_url': direct_url,
        'size_bytes': size_bytes,
        'message': msg,
    }


_FP_CACHE = {}  # vm_dir -> (stat_sig, cached_at, fp)


def _cached_build_fingerprint(vm_dir):
    if not vm_dir:
        return ''
    key = os.path.abspath(vm_dir)
    sig_parts = []
    for rel in ('build.sh', 'models.py', os.path.join('patches', 'series'), 'patches'):
        p = os.path.join(key, rel)
        try:
            st = os.stat(p)
            sig_parts.append((st.st_mtime_ns, st.st_size))
        except OSError:
            sig_parts.append(None)
    sig = tuple(sig_parts)
    hit = _FP_CACHE.get(key)
    now = time.time()
    if hit and hit[0] == sig and (now - hit[1]) < 60.0:
        return hit[2]
    try:
        fp = vm_models.compute_build_fingerprint(vm_dir)
    except Exception:
        fp = ''
    _FP_CACHE[key] = (sig, now, fp)
    return fp


def local_cache_status(cache_tgz, cache_sha, vm_dir, build_cache_enabled=True, remote_url=''):
    """Inspect local llama.cpp build cache file, fingerprint match, and active acceleration mode."""
    want_fp = _cached_build_fingerprint(vm_dir)

    have_fp = ''
    if cache_sha and os.path.isfile(cache_sha):
        try:
            with open(cache_sha, 'r', encoding='utf-8') as f:
                have_fp = f.read().strip()
        except OSError:
            have_fp = ''

    local_exists = bool(cache_tgz and os.path.isfile(cache_tgz))
    local_size = 0
    if local_exists:
        try:
            local_size = os.path.getsize(cache_tgz)
        except OSError:
            local_size = 0

    local_valid = bool(local_exists and local_size > 0 and want_fp and have_fp == want_fp)
    local_stale = bool(local_exists and not local_valid)

    rem_clean = (remote_url or '').strip()
    rem_kind = ''
    rem_resolved = ''
    if rem_clean:
        try:
            rem_resolved, rem_kind = normalize_cache_url(rem_clean)
        except ValueError:
            rem_kind = 'invalid'

    if not build_cache_enabled:
        eff_mode = 'disabled'
    elif rem_clean and rem_kind in ('gdrive', 'https'):
        eff_mode = 'remote'
    elif local_valid:
        eff_mode = 'local'
    else:
        eff_mode = 'pending'

    return {
        'enabled': bool(build_cache_enabled),
        'effective_mode': eff_mode,
        'local_exists': local_exists,
        'local_valid': local_valid,
        'local_stale': local_stale,
        'local_size_bytes': local_size,
        'local_path': cache_tgz,
        'local_fp': have_fp[:12],
        'expected_fp': want_fp[:12],
        'remote_url': rem_clean,
        'remote_kind': rem_kind,
        'remote_resolved_url': rem_resolved,
    }
