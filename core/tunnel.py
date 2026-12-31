"""Dual-mode Cloudflare Tunnel manager.

Mode A ('gateway', default): Runs cloudflared locally (or in Docker sidecar) pointing at the
  local/container gateway (127.0.0.1:PORT). Fixed domain stays online 24/7 while G4 sleeps;
  authorized requests with allow_cold_start=True wake G4 on demand.
Mode B ('vm', optional): Installs/runs cloudflared directly inside the Colab G4 VM pointing at
  vm/gate.py (:18080), delivering lowest latency while enforcing client_keys.json Bearer auth.
"""
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

QUICK_URL_RE = re.compile(r'https://[a-z0-9-]+\.trycloudflare\.com', re.IGNORECASE)
CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)

CLOUDFLARED_RELEASES_API = 'https://api.github.com/repos/cloudflare/cloudflared/releases/latest'
CLOUDFLARED_LATEST_BASE = 'https://github.com/cloudflare/cloudflared/releases/latest/download/'
CLOUDFLARED_MIN_BYTES = 1024 * 1024        # 1 MiB sanity floor
CLOUDFLARED_MAX_BYTES = 256 * 1024 * 1024  # 256 MiB safety ceiling

_MACHO_MAGICS = (
    b'\xfe\xed\xfa\xce',
    b'\xfe\xed\xfa\xcf',
    b'\xce\xfa\xed\xfe',
    b'\xcf\xfa\xed\xfe',
    b'\xca\xfe\xba\xbe',
    b'\xbe\xba\xfe\xca',
)
_OFFICIAL_DOWNLOAD_HOSTS = frozenset({
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
})


def managed_cloudflared_path(state_dir):
    """Return the managed cloudflared binary path inside state/bin."""
    if not state_dir:
        return ''
    exe_name = 'cloudflared.exe' if os.name == 'nt' else 'cloudflared'
    return os.path.join(os.path.abspath(state_dir), 'bin', exe_name)


def _cloudflared_asset_info(sys_platform=None, machine=None):
    """Return (asset_name, target_exe_name, magic_kind, is_tgz) for the current OS/arch."""
    plat = str(sys_platform or sys.platform or '').lower()
    arch = str(machine or platform.machine() or '').lower()
    if plat.startswith('win') or plat == 'nt':
        if arch in ('x86', 'i386', 'i686', '386'):
            return 'cloudflared-windows-386.exe', 'cloudflared.exe', 'pe', False
        return 'cloudflared-windows-amd64.exe', 'cloudflared.exe', 'pe', False
    if plat == 'darwin':
        if arch in ('arm64', 'aarch64'):
            return 'cloudflared-darwin-arm64.tgz', 'cloudflared', 'macho', True
        if arch in ('x86_64', 'amd64'):
            return 'cloudflared-darwin-amd64.tgz', 'cloudflared', 'macho', True
        raise RuntimeError('不支持当前 macOS 架构 (%s) 的自动下载，请通过 brew install cloudflared 安装' % arch)
    if plat.startswith('linux'):
        if arch in ('aarch64', 'arm64'):
            return 'cloudflared-linux-arm64', 'cloudflared', 'elf', False
        if arch in ('x86_64', 'amd64'):
            return 'cloudflared-linux-amd64', 'cloudflared', 'elf', False
        if arch in ('i386', 'i686', '386', 'x86'):
            return 'cloudflared-linux-386', 'cloudflared', 'elf', False
        raise RuntimeError('不支持当前 Linux 架构 (%s) 的自动下载，请手动安装 cloudflared' % arch)
    raise RuntimeError('不支持当前系统 (%s/%s) 的自动下载，请手动安装 cloudflared' % (plat, arch))


def _parse_release_sha256(release_body, asset_name):
    """Parse the 64-hex SHA256 digest for `asset_name` line-by-line from a Cloudflare release body."""
    body = str(release_body or '')
    name = str(asset_name or '').strip()
    if not body or not name:
        return ''
    esc = re.escape(name)
    pat_name_first = re.compile(
        r'(?<![A-Za-z0-9._-])' + esc + r'(?![A-Za-z0-9._-])[ \t]*[: \t]+[ \t]*([0-9a-fA-F]{64})(?![0-9a-fA-F])'
    )
    pat_sha_first = re.compile(
        r'(?<![0-9a-fA-F])([0-9a-fA-F]{64})[ \t]+\*?' + esc + r'(?![A-Za-z0-9._-])'
    )
    for line in body.splitlines():
        if name not in line:
            continue
        m = pat_name_first.search(line) or pat_sha_first.search(line)
        if m:
            return m.group(1).lower()
    return ''


def _verify_executable_magic(path, magic_kind):
    with open(path, 'rb') as f:
        head = f.read(4)
    if magic_kind == 'pe':
        return head.startswith(b'MZ')
    if magic_kind == 'elf':
        return head == b'\x7fELF'
    if magic_kind == 'macho':
        return head in _MACHO_MAGICS
    return False


def _verify_cloudflared_binary(path, magic_kind, min_bytes=CLOUDFLARED_MIN_BYTES, run_smoke=True):
    """Verify binary size, executable header magic, and optional `cloudflared --version` smoke check."""
    if not path or not os.path.isfile(path):
        raise RuntimeError('下载的 cloudflared 文件不存在')
    size = os.path.getsize(path)
    if size < int(min_bytes):
        raise RuntimeError('下载的 cloudflared 文件异常过小（%d 字节），可能被网络劫持或返回了错误页面' % size)
    if not _verify_executable_magic(path, magic_kind):
        raise RuntimeError('下载的文件不是有效的 %s 可执行程序（文件头校验失败）' % magic_kind.upper())
    if os.name != 'nt':
        os.chmod(path, 0o755)
    if run_smoke:
        kw = dict(
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=15,
        )
        if os.name == 'nt':
            kw['creationflags'] = CREATE_NO_WINDOW
        try:
            proc = subprocess.run([path, '--version'], **kw)
        except Exception as exc:
            raise RuntimeError('cloudflared 试运行校验失败：%s' % exc)
        out = (proc.stdout or b'').decode('utf-8', 'replace').strip()
        if proc.returncode != 0 or 'cloudflared' not in out.lower():
            raise RuntimeError('cloudflared 版本自检未通过 (rc=%s): %s' % (proc.returncode, out[:160]))
        return out.splitlines()[0].strip() if out else 'cloudflared'
    return 'cloudflared'


def _extract_tgz_cloudflared(tgz_path, dst_path, max_bytes=CLOUDFLARED_MAX_BYTES):
    """Safely extract only the `cloudflared` binary from a macOS .tgz archive."""
    with tarfile.open(tgz_path, 'r:gz') as tf:
        target_member = None
        for member in tf.getmembers():
            if not member.isfile():
                continue
            norm = os.path.normpath(member.name).replace('\\', '/')
            if norm.startswith('/') or norm.startswith('../') or '/..' in norm:
                continue
            if os.path.basename(norm) == 'cloudflared':
                target_member = member
                break
        if target_member is None:
            raise RuntimeError('下载的压缩包中未找到 cloudflared 可执行文件')
        if target_member.size > int(max_bytes):
            raise RuntimeError('压缩包内 cloudflared 体积超过安全上限')
        src_fp = tf.extractfile(target_member)
        if src_fp is None:
            raise RuntimeError('无法读取压缩包内的 cloudflared 文件')
        written = 0
        with src_fp, open(dst_path, 'wb') as out_fp:
            while True:
                chunk = src_fp.read(256 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > int(max_bytes):
                    raise RuntimeError('解压后的 cloudflared 体积超过安全上限')
                out_fp.write(chunk)


class _HttpOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme not in ('http', 'https'):
            raise urllib.error.URLError('Blocked non-HTTP(S) redirect scheme: %s' % parsed.scheme)
        orig_scheme = urllib.parse.urlparse(getattr(req, 'full_url', '') or '').scheme.lower()
        if orig_scheme == 'https' and parsed.scheme.lower() != 'https':
            raise urllib.error.URLError('Blocked HTTPS-to-HTTP redirect downgrade')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_urlopen(req, timeout=30.0):
    opener = urllib.request.build_opener(_HttpOnlyRedirectHandler)
    return opener.open(req, timeout=timeout)


def _fetch_official_release_target(asset_name, api_url=CLOUDFLARED_RELEASES_API, timeout=8.0, urlopen_fn=None):
    """Best-effort query GitHub Releases API to pin exact tag URL and official SHA256 checksum."""
    open_fn = urlopen_fn or _default_urlopen
    fallback_url = CLOUDFLARED_LATEST_BASE + asset_name
    req = urllib.request.Request(
        api_url,
        headers={
            'Accept': 'application/vnd.github+json',
            'User-Agent': 'deepseek-colab',
        },
    )
    try:
        with open_fn(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024)
        obj = json.loads(raw.decode('utf-8', 'replace'))
        if not isinstance(obj, dict):
            return fallback_url, ''
        dl_url = ''
        sha256 = ''
        for asset in obj.get('assets') or []:
            if not isinstance(asset, dict):
                continue
            if str(asset.get('name') or '').strip() == asset_name:
                cand_url = str(asset.get('browser_download_url') or '').strip()
                parsed = urllib.parse.urlparse(cand_url)
                if parsed.scheme == 'https' and (parsed.hostname or '').lower() in _OFFICIAL_DOWNLOAD_HOSTS:
                    dl_url = cand_url
                digest = str(asset.get('digest') or '').strip()
                if digest.lower().startswith('sha256:'):
                    hex_part = digest.split(':', 1)[1].strip().lower()
                    if re.fullmatch(r'[0-9a-f]{64}', hex_part):
                        sha256 = hex_part
                break
        if not sha256:
            sha256 = _parse_release_sha256(obj.get('body') or '', asset_name)
        return (dl_url or fallback_url), (sha256 if dl_url else '')
    except Exception:
        return fallback_url, ''


def download_cloudflared(
    state_dir,
    progress_cb=None,
    download_url='',
    expected_sha256='',
    min_bytes=CLOUDFLARED_MIN_BYTES,
    max_bytes=CLOUDFLARED_MAX_BYTES,
    run_smoke=True,
    api_url=CLOUDFLARED_RELEASES_API,
    urlopen_fn=None,
    sys_platform=None,
    machine=None,
):
    """Download, verify, and atomically install `cloudflared` into `<state_dir>/bin/`.

    Supports official Cloudflare GitHub Releases (with best-effort API SHA256 verification),
    system/env HTTP(S) proxies, and `LLM_CLOUDFLARED_URL` mirror override.
    """
    if not state_dir:
        raise RuntimeError('未指定本地 state 目录，无法保存 cloudflared')
    asset_name, target_exe, magic_kind, is_tgz = _cloudflared_asset_info(
        sys_platform=sys_platform, machine=machine
    )
    bin_dir = os.path.join(os.path.abspath(state_dir), 'bin')
    os.makedirs(bin_dir, exist_ok=True)
    target_path = os.path.join(bin_dir, target_exe)

    def _emit(phase, downloaded=0, total=0):
        if callable(progress_cb):
            pct = int(min(100, round(downloaded * 100.0 / total))) if total > 0 else 0
            try:
                progress_cb({
                    'phase': phase,
                    'downloaded_bytes': int(downloaded),
                    'total_bytes': int(total),
                    'percent': pct,
                })
            except Exception:
                pass

    _emit('resolving', 0, 0)
    env_url = os.environ.get('LLM_CLOUDFLARED_URL', '').strip()
    url = str(download_url or env_url or '').strip()
    want_sha = str(expected_sha256 or '').strip().lower()
    if url:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc:
            raise RuntimeError('无效的 cloudflared 下载地址（仅支持 http/https）')
    else:
        url, api_sha = _fetch_official_release_target(
            asset_name, api_url=api_url, timeout=8.0, urlopen_fn=urlopen_fn
        )
        if not want_sha:
            want_sha = api_sha

    open_fn = urlopen_fn or _default_urlopen
    tag = '%d.%d' % (os.getpid(), threading.get_ident())
    dl_tmp = os.path.join(bin_dir, 'cloudflared.%s.dl.tmp' % tag)
    # Keep .exe suffix on Windows so CreateProcess / SmartScreen treat staged smoke-test binary cleanly
    bin_tmp = os.path.join(
        bin_dir,
        ('cloudflared.%s.tmp.exe' % tag) if target_exe.endswith('.exe') else ('cloudflared.%s.tmp' % tag),
    )

    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'deepseek-colab'})
        _emit('downloading', 0, 0)
        hasher = hashlib.sha256()
        downloaded = 0
        total = 0
        with open_fn(req, timeout=60.0) as resp:
            cl_hdr = getattr(resp, 'headers', None)
            if cl_hdr is not None:
                try:
                    total = max(0, int(cl_hdr.get('Content-Length') or 0))
                except (TypeError, ValueError):
                    total = 0
            if total > int(max_bytes):
                raise RuntimeError('远端文件大小 (%d 字节) 超过安全上限' % total)
            with open(dl_tmp, 'wb') as out_fp:
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > int(max_bytes):
                        raise RuntimeError('下载数据量超过安全上限 (%d MiB)' % (int(max_bytes) // (1024 * 1024)))
                    hasher.update(chunk)
                    out_fp.write(chunk)
                    _emit('downloading', downloaded, total)

        if total > 0 and downloaded != total:
            raise RuntimeError('下载未完成（已接收 %d / %d 字节），网络连接中断' % (downloaded, total))

        actual_sha = hasher.hexdigest().lower()
        _emit('verifying', downloaded, total or downloaded)
        if want_sha and actual_sha != want_sha:
            raise RuntimeError(
                'cloudflared SHA256 校验不匹配（期望 %s…，实际 %s…），已拒绝安装'
                % (want_sha[:12], actual_sha[:12])
            )

        if is_tgz:
            _extract_tgz_cloudflared(dl_tmp, bin_tmp, max_bytes=max_bytes)
        else:
            os.replace(dl_tmp, bin_tmp)

        ver_str = _verify_cloudflared_binary(
            bin_tmp, magic_kind=magic_kind, min_bytes=min_bytes, run_smoke=run_smoke
        )
        os.replace(bin_tmp, target_path)
        _emit('done', downloaded, total or downloaded)
        return {
            'path': target_path,
            'version': ver_str,
            'sha256': actual_sha,
            'sha256_verified': bool(want_sha),
            'size_bytes': os.path.getsize(target_path),
            'source_url': url,
        }
    finally:
        for leftover in (dl_tmp, bin_tmp):
            try:
                if os.path.exists(leftover):
                    os.remove(leftover)
            except OSError:
                pass


def _is_usable_binary(path):
    if not path or not os.path.isfile(path):
        return False
    if os.name != 'nt':
        return os.access(path, os.X_OK)
    return True


def find_cloudflared(state_dir=None):
    """Locate cloudflared binary across explicit env, PATH, state/bin, and common install paths."""
    env_bin = os.environ.get('LLM_CLOUDFLARED', '').strip()
    if _is_usable_binary(env_bin):
        return env_bin
    found = shutil.which('cloudflared')
    if _is_usable_binary(found):
        return found

    candidates = []
    if state_dir:
        candidates.append(managed_cloudflared_path(state_dir))

    if os.name == 'nt':
        local_app = os.environ.get('LOCALAPPDATA', '').strip()
        user_prof = os.environ.get('USERPROFILE', '').strip() or os.path.expanduser('~')
        prog_files = os.environ.get('ProgramFiles', '').strip() or r'C:\Program Files'
        prog_files_x86 = os.environ.get('ProgramFiles(x86)', '').strip() or r'C:\Program Files (x86)'
        prog_data = os.environ.get('ProgramData', '').strip() or r'C:\ProgramData'
        candidates.extend([
            os.path.join(prog_files_x86, 'cloudflared', 'cloudflared.exe'),
            os.path.join(prog_files, 'cloudflared', 'cloudflared.exe'),
            os.path.join(local_app, 'Microsoft', 'WinGet', 'Links', 'cloudflared.exe') if local_app else '',
            os.path.join(local_app, 'Programs', 'cloudflared', 'cloudflared.exe') if local_app else '',
            os.path.join(user_prof, 'scoop', 'shims', 'cloudflared.exe') if user_prof else '',
            os.path.join(user_prof, '.cloudflared', 'cloudflared.exe') if user_prof else '',
            os.path.join(prog_data, 'chocolatey', 'bin', 'cloudflared.exe'),
        ])
    else:
        candidates.extend([
            '/usr/local/bin/cloudflared',
            '/usr/bin/cloudflared',
            '/opt/homebrew/bin/cloudflared',
            os.path.expanduser('~/.local/bin/cloudflared'),
        ])

    for cand in candidates:
        if _is_usable_binary(cand):
            return cand
    return None


def mask_token(tok):
    s = (tok or '').strip()
    if not s:
        return ''
    return '%s...%s' % (s[:6], s[-4:]) if len(s) > 12 else '****'


def build_gateway_cloudflared_cmd(binary, local_port, token='', domain=''):
    """Return (argv, env_updates) with token injected via TUNNEL_TOKEN env (never argv)."""
    if token and domain:
        return [binary, 'tunnel', '--no-autoupdate', 'run'], {'TUNNEL_TOKEN': token.strip()}
    return [binary, 'tunnel', '--no-autoupdate', '--url', 'http://127.0.0.1:%d' % int(local_port)], {}


def build_vm_tunnel_start_cmd(token='', domain='', vm_port=18080):
    """Return shell script executed on the Colab VM to launch cloudflared -> vm/gate.py."""
    mode = 'named' if (token and domain) else 'quick'
    py_code = r'''
import os, re, shutil, subprocess, time
MODE = %r
TOKEN = %r
DOMAIN = %r
PORT = %d
BIN = "/usr/local/bin/cloudflared"
RES = "/content/res"
os.makedirs(RES, exist_ok=True)
if not os.path.exists(BIN):
    subprocess.run(
        ["bash", "-lc", "curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o /usr/local/bin/cloudflared && chmod +x /usr/local/bin/cloudflared"],
        check=True,
    )
# Stop any previous VM tunnel
pid_file = os.path.join(RES, "vm_tunnel.pid")
if os.path.exists(pid_file):
    try:
        os.kill(int(open(pid_file).read().strip()), 15)
        time.sleep(0.5)
    except Exception:
        pass
log_file = os.path.join(RES, "vm_tunnel.log")
env = dict(os.environ)
if MODE == "named":
    env["TUNNEL_TOKEN"] = TOKEN
    cmd = [BIN, "tunnel", "--no-autoupdate", "run"]
else:
    cmd = [BIN, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{PORT}"]
with open(log_file, "wb") as lf:
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=lf, stderr=subprocess.STDOUT, env=env, start_new_session=True)
with open(pid_file, "w") as pf:
    pf.write(str(p.pid))
url = f"https://{DOMAIN}" if MODE == "named" else ""
if MODE == "quick":
    for _ in range(40):
        time.sleep(0.5)
        try:
            txt = open(log_file, "r", errors="replace").read()
        except OSError:
            txt = ""
        m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", txt, re.I)
        if m:
            url = m.group(0)
            break
with open(os.path.join(RES, "vm_tunnel_url.txt"), "w") as uf:
    uf.write(url + "\n")
print("VM_TUNNEL_URL=" + url)
''' % (mode, token, domain, int(vm_port))
    return py_code


class CloudflareTunnelManager:
    """Supervises Mode A (gateway-side) and Mode B (VM-direct) Cloudflare Tunnels."""

    def __init__(self, state_dir, local_port=18080, on_host_change=None, log_fn=None, download_fn=None):
        self.state_dir = state_dir
        self.cfg_path = os.path.join(state_dir, 'cloudflare.json')
        self.local_port = int(local_port)
        self.on_host_change = on_host_change or (lambda host: None)
        self.log_fn = log_fn or (lambda msg: None)
        self._download_fn = download_fn or download_cloudflared
        self._lock = threading.Lock()
        self._proc = None
        self._active_mode = None
        self._active_url = ''
        self._last_error = ''
        self._running = False
        self._installing = False
        self._install_gen = 0
        self._install_progress = {'phase': '', 'downloaded_bytes': 0, 'total_bytes': 0, 'percent': 0}
        self._install_error = ''
        self._install_auto_start = False
        self._install_auto_port = None
        self._install_before_start = None

    def find_binary(self):
        return find_cloudflared(self.state_dir)

    def load_config(self):
        cfg = {
            'mode': 'gateway',
            'domain': os.environ.get('CF_TUNNEL_DOMAIN', '').strip(),
            'token': os.environ.get('CF_TUNNEL_TOKEN', '').strip(),
            'access_client_id': os.environ.get('CF_ACCESS_CLIENT_ID', '').strip(),
        }
        if os.path.exists(self.cfg_path):
            try:
                saved = json.load(open(self.cfg_path, 'r', encoding='utf-8'))
                if isinstance(saved, dict):
                    for k in ('mode', 'domain', 'token', 'access_client_id'):
                        if saved.get(k) is not None and saved.get(k) != '':
                            cfg[k] = str(saved[k]).strip()
            except (OSError, ValueError):
                pass
        cfg['domain'] = cfg['domain'].removeprefix('https://').removeprefix('http://').strip('/')
        if cfg['mode'] not in ('gateway', 'vm'):
            cfg['mode'] = 'gateway'
        return cfg

    def save_config(self, mode=None, domain=None, token=None, access_client_id=None):
        os.makedirs(self.state_dir, exist_ok=True)
        cfg = self.load_config()
        if mode is not None:
            if mode not in ('gateway', 'vm'):
                raise ValueError("tunnel mode must be 'gateway' or 'vm'")
            cfg['mode'] = mode
        if domain is not None:
            cfg['domain'] = domain.strip().removeprefix('https://').removeprefix('http://').strip('/')
        if token is not None:
            cfg['token'] = token.strip()
        if access_client_id is not None:
            cfg['access_client_id'] = access_client_id.strip()
        tmp = '%s.%d.tmp' % (self.cfg_path, os.getpid())
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(json.dumps(cfg, indent=2).encode('utf-8'))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.cfg_path)
        return self.public_config()

    def public_config(self):
        cfg = self.load_config()
        bin_path = self.find_binary() or ''
        return {
            'mode': cfg['mode'],
            'domain': cfg['domain'],
            'has_token': bool(cfg['token']),
            'token_masked': mask_token(cfg['token']),
            'named_ready': bool(cfg['domain'] and cfg['token']),
            'cloudflared_found': bool(bin_path),
            'cloudflared_path': bin_path,
            'access_client_id_set': bool(cfg['access_client_id']),
        }

    def status(self):
        pub_cfg = self.public_config()
        with self._lock:
            alive = self._proc is not None and self._proc.poll() is None
            running = alive if self._active_mode == 'gateway' else self._running
            if self._active_mode == 'gateway' and not alive and self._running:
                self._running = False
                running = False
            if (not self._installing) and pub_cfg.get('cloudflared_found') and self._install_error:
                self._install_error = ''
            install_snap = {
                'installing': bool(self._installing),
                'auto_start': bool(self._install_auto_start),
                'progress': dict(self._install_progress),
                'error': str(self._install_error or ''),
            }
            return {
                'running': running,
                'mode': self._active_mode or pub_cfg['mode'],
                'url': self._active_url,
                'error': self._last_error,
                'install': install_snap,
                'config': pub_cfg,
            }

    def install_cloudflared_async(self, auto_start=False, local_port=None, on_before_start=None):
        """Download official cloudflared into state/bin asynchronously; optionally start gateway tunnel after."""
        with self._lock:
            if self._installing:
                if auto_start:
                    self._install_auto_start = True
                    if local_port is not None:
                        self._install_auto_port = int(local_port)
                    if callable(on_before_start):
                        self._install_before_start = on_before_start
                already_running = True
            else:
                already_running = False

        if already_running:
            return {'ok': True, 'installing': True, 'already_installed': False, 'tunnel': self.status()}

        existing = self.find_binary()
        if existing:
            with self._lock:
                self._install_error = ''
            if auto_start:
                if callable(on_before_start):
                    try:
                        on_before_start()
                    except Exception:
                        pass
                st = self.start_gateway(local_port=local_port)
                return {'ok': True, 'installing': False, 'already_installed': True, 'tunnel': st}
            return {'ok': True, 'installing': False, 'already_installed': True, 'tunnel': self.status()}

        with self._lock:
            if self._installing:
                if auto_start:
                    self._install_auto_start = True
                    if local_port is not None:
                        self._install_auto_port = int(local_port)
                    if callable(on_before_start):
                        self._install_before_start = on_before_start
                already_running = True
            else:
                self._installing = True
                self._install_gen += 1
                self._install_error = ''
                self._last_error = ''
                self._install_progress = {'phase': 'resolving', 'downloaded_bytes': 0, 'total_bytes': 0, 'percent': 0}
                self._install_auto_start = bool(auto_start)
                self._install_auto_port = int(local_port) if local_port is not None else self.local_port
                self._install_before_start = on_before_start if callable(on_before_start) else None
                already_running = False

        if already_running:
            return {'ok': True, 'installing': True, 'already_installed': False, 'tunnel': self.status()}

        def _on_progress(prog):
            with self._lock:
                if self._installing:
                    self._install_progress = dict(prog or {})

        def _worker():
            dl_err = ''
            try:
                info = self._download_fn(self.state_dir, progress_cb=_on_progress)
                self.log_fn(
                    'tunnel: downloaded cloudflared (%s, %.1f MB, sha256_verified=%s)'
                    % (
                        info.get('version') or 'ok',
                        float(info.get('size_bytes') or 0) / (1024 * 1024),
                        bool(info.get('sha256_verified')),
                    )
                )
            except Exception as exc:
                dl_err = str(exc)
                self.log_fn('tunnel: cloudflared download failed: %s' % dl_err)

            do_start = False
            start_port = self.local_port
            before_cb = None
            arm_gen = 0
            with self._lock:
                if dl_err:
                    self._installing = False
                    self._install_error = dl_err
                    self._install_progress = {'phase': 'error', 'downloaded_bytes': 0, 'total_bytes': 0, 'percent': 0}
                    self._install_auto_start = False
                    self._install_before_start = None
                    return
                if self._install_auto_start:
                    do_start = True
                    arm_gen = self._install_gen
                    start_port = self._install_auto_port or self.local_port
                    before_cb = self._install_before_start
                    self._install_progress = dict(self._install_progress, phase='starting', percent=100)
                else:
                    self._installing = False
                    self._install_error = ''
                    self._install_auto_start = False
                    self._install_before_start = None
                    return

            if do_start:
                if callable(before_cb):
                    try:
                        before_cb()
                    except Exception:
                        pass
                should_launch = False
                with self._lock:
                    if self._install_gen == arm_gen and self._install_auto_start:
                        should_launch = True
                    self._install_auto_start = False
                    self._install_before_start = None
                    if not should_launch:
                        self._installing = False
                        self._install_error = ''
                        return
                try:
                    self.start_gateway(local_port=start_port)
                except Exception as exc:
                    with self._lock:
                        self._last_error = str(exc)
                    self.log_fn('tunnel: auto-start after cloudflared download failed: %s' % exc)
                finally:
                    with self._lock:
                        self._installing = False
                        self._install_error = ''

        threading.Thread(target=_worker, daemon=True).start()
        return {'ok': True, 'installing': True, 'already_installed': False, 'tunnel': self.status()}

    def start_gateway(self, local_port=None):
        binary = self.find_binary()
        if not binary:
            raise RuntimeError(
                '未在本机检测到 cloudflared（可在「隧道」页点击「一键下载」，或手动执行 winget install Cloudflare.cloudflared）'
            )
        cfg = self.load_config()
        port = int(local_port or self.local_port)
        self.stop_gateway()

        argv, env_upd = build_gateway_cloudflared_cmd(binary, port, cfg['token'], cfg['domain'])
        env = dict(os.environ, **env_upd)
        kw = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        if os.name == 'nt':
            kw['creationflags'] = CREATE_NO_WINDOW
        else:
            kw['start_new_session'] = True
        p = subprocess.Popen(argv, **kw)
        with self._lock:
            self._proc = p
            self._active_mode = 'gateway'
            self._running = True
            self._last_error = ''
            self._install_error = ''
            self._active_url = ('https://' + cfg['domain']) if (cfg['domain'] and cfg['token']) else ''
        if cfg['domain'] and cfg['token']:
            self.on_host_change(cfg['domain'])

        def _reader():
            try:
                for raw in p.stdout:
                    line = raw.decode('utf-8', 'replace').strip()
                    m = QUICK_URL_RE.search(line)
                    if m:
                        url = m.group(0)
                        host = url.removeprefix('https://').strip('/')
                        with self._lock:
                            self._active_url = url
                        self.on_host_change(host)
                        self.log_fn('tunnel(gateway) url: ' + url)
                    elif 'error' in line.lower() and not line.lower().startswith('err="context canceled"'):
                        with self._lock:
                            self._last_error = line[-200:]
            except Exception:
                pass
            finally:
                with self._lock:
                    if self._proc is p:
                        self._running = False

        threading.Thread(target=_reader, daemon=True).start()
        if not (cfg['domain'] and cfg['token']):
            deadline = time.time() + 20.0
            while time.time() < deadline:
                if p.poll() is not None:
                    raise RuntimeError('cloudflared exited early: ' + (self._last_error or str(p.returncode)))
                with self._lock:
                    if self._active_url:
                        break
                time.sleep(0.3)
        self.log_fn('tunnel(gateway) started: %s' % (self._active_url or 'pending'))
        return self.status()

    def stop_gateway(self):
        with self._lock:
            self._install_gen += 1
            self._install_auto_start = False
            self._install_before_start = None
            p = self._proc
            self._proc = None
            if self._active_mode == 'gateway':
                self._running = False
                self._active_url = ''
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self.on_host_change('')

    def start_vm(self, vmx_exec_fn, vm_port=18080):
        cfg = self.load_config()
        py_code = build_vm_tunnel_start_cmd(cfg['token'], cfg['domain'], vm_port=vm_port)
        rc, out = vmx_exec_fn(py_code, 90)
        if rc != 0:
            raise RuntimeError('VM tunnel start failed: ' + (out or '')[-300:])
        m = re.search(r'VM_TUNNEL_URL=(https://\S+)', out or '')
        url = m.group(1).strip() if m else (('https://' + cfg['domain']) if (cfg['domain'] and cfg['token']) else '')
        if not url:
            raise RuntimeError('VM tunnel started without returning a URL: ' + (out or '')[-200:])
        with self._lock:
            self._install_gen += 1
            self._install_auto_start = False
            self._install_before_start = None
            self._active_mode = 'vm'
            self._active_url = url
            self._running = True
            self._last_error = ''
            self._install_error = ''
        self.log_fn('tunnel(vm) started: ' + url)
        return self.status()

    def stop_vm(self, vmx_exec_fn):
        try:
            vmx_exec_fn(
                'import os, signal\n'
                'p="/content/res/vm_tunnel.pid"\n'
                'if os.path.exists(p):\n'
                '  try: os.kill(int(open(p).read().strip()), signal.SIGTERM)\n'
                '  except Exception: pass\n'
                '  os.remove(p)\n'
                'print("VM_TUNNEL_STOPPED")\n',
                30,
            )
        except Exception:
            pass
        with self._lock:
            if self._active_mode == 'vm':
                self._running = False
                self._active_url = ''
        self.log_fn('tunnel(vm) stopped')
        return self.status()

    def stop_all(self, vmx_exec_fn=None):
        with self._lock:
            self._install_gen += 1
            self._install_auto_start = False
            self._install_before_start = None
        self.stop_gateway()
        if self._active_mode == 'vm' and vmx_exec_fn is not None:
            self.stop_vm(vmx_exec_fn)
        with self._lock:
            self._running = False
            self._active_url = ''
        return self.status()
