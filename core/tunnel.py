"""Dual-mode Cloudflare Tunnel manager.

Mode A ('gateway', default): Runs cloudflared locally (or in Docker sidecar) pointing at the
  local/container gateway (127.0.0.1:PORT). Fixed domain stays online 24/7 while G4 sleeps;
  authorized requests with allow_cold_start=True wake G4 on demand.
Mode B ('vm', optional): Installs/runs cloudflared directly inside the Colab G4 VM pointing at
  vm/gate.py (:18080), delivering lowest latency while enforcing client_keys.json Bearer auth.
"""
import json
import os
import re
import shutil
import subprocess
import threading
import time

QUICK_URL_RE = re.compile(r'https://[a-z0-9-]+\.trycloudflare\.com', re.IGNORECASE)
CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)


def find_cloudflared():
    found = shutil.which('cloudflared')
    if found:
        return found
    for cand in (
        r'C:\Program Files (x86)\cloudflared\cloudflared.exe',
        r'C:\Program Files\cloudflared\cloudflared.exe',
        '/usr/local/bin/cloudflared',
        '/usr/bin/cloudflared',
    ):
        if os.path.exists(cand):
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

    def __init__(self, state_dir, local_port=18080, on_host_change=None, log_fn=None):
        self.state_dir = state_dir
        self.cfg_path = os.path.join(state_dir, 'cloudflare.json')
        self.local_port = int(local_port)
        self.on_host_change = on_host_change or (lambda host: None)
        self.log_fn = log_fn or (lambda msg: None)
        self._lock = threading.Lock()
        self._proc = None
        self._active_mode = None
        self._active_url = ''
        self._last_error = ''
        self._running = False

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
        return {
            'mode': cfg['mode'],
            'domain': cfg['domain'],
            'has_token': bool(cfg['token']),
            'token_masked': mask_token(cfg['token']),
            'named_ready': bool(cfg['domain'] and cfg['token']),
            'cloudflared_found': bool(find_cloudflared()),
            'access_client_id_set': bool(cfg['access_client_id']),
        }

    def status(self):
        with self._lock:
            alive = self._proc is not None and self._proc.poll() is None
            running = alive if self._active_mode == 'gateway' else self._running
            if self._active_mode == 'gateway' and not alive and self._running:
                self._running = False
                running = False
            return {
                'running': running,
                'mode': self._active_mode or self.load_config()['mode'],
                'url': self._active_url,
                'error': self._last_error,
                'config': self.public_config(),
            }

    def start_gateway(self, local_port=None):
        binary = find_cloudflared()
        if not binary:
            raise RuntimeError('cloudflared not found in PATH or Program Files')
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
            self._active_mode = 'vm'
            self._active_url = url
            self._running = True
            self._last_error = ''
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
        self.stop_gateway()
        if self._active_mode == 'vm' and vmx_exec_fn is not None:
            self.stop_vm(vmx_exec_fn)
        with self._lock:
            self._running = False
            self._active_url = ''
        return self.status()
