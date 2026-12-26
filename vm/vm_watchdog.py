"""Autonomous in-VM dead-man's switch and crash forensics collector.

Runs detached on the VM after gate opens. Even if the user's Windows PC crashes, sleeps,
or loses internet, this watchdog wipes /content/secrets, terminates llama-server/cloudflared,
and requests Colab runtime unassign/shutdown when any safety trigger fires:
  1. hard_cap:        total runtime exceeds MAX_HOURS * 3600 + grace
  2. vm_idle_timeout: inflight == 0 and idle exceeds IDLE_MIN * 60 + grace
  3. host_orphaned:   host_heartbeat stale > HOST_HEARTBEAT_TIMEOUT_S and no live VM tunnel
  4. server_crashed:  after READY, llama-server PID missing for 2 consecutive checks ->
                      captures a redacted crash report, waits briefly (<=20s, exiting
                      immediately once host acknowledges pull), then calls runtime.unassign().
"""
import datetime
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time


_BJ_TZ = datetime.timezone(datetime.timedelta(hours=8))
MAX_CRASH_REPORT_BYTES = 60000
_DMESG_MATCH_RE = re.compile(
    r'oom|out of memory|killed process|memory cgroup|nvrm|xid|cuda|segfault|traps:|sigsegv|sigabrt|sigbus|llama-server|ggml_assert',
    re.IGNORECASE,
)


def _read_json(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write_json_atomic(path, payload):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def _read_int(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _pid_alive(pid):
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def redact_text(text):
    """Scrub bearer tokens, API/admin keys, HF tokens, JWTs, and emails from VM diagnostics."""
    out = str(text or '')
    out = re.sub(r'(Bearer\s+)\S+', r'\1***', out, flags=re.IGNORECASE)
    out = re.sub(r'\b(sk-ds41-|adm-ds41-)[A-Za-z0-9_-]{6,}', r'\1***', out)
    out = re.sub(r'\bhf_[A-Za-z0-9]{10,}', 'hf_***', out)
    out = re.sub(r'\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.?[A-Za-z0-9_-]*', 'eyJ***', out)
    out = re.sub(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '***@***', out)
    return out


def classify_crash_cause(dmesg_text, server_log_tail):
    """Deterministic crash root-cause classifier from dmesg and server.log tail."""
    dm = str(dmesg_text or '').lower()
    sl = str(server_log_tail or '').lower()
    combined = dm + '\n' + sl
    if any(k in dm for k in ('oom-killer', 'out of memory: killed', 'killed process', 'memory cgroup out of memory', 'oom_reaper')):
        return 'oom_killer'
    if any(k in combined for k in ('nvrm: xid', 'xid (', 'cuda error', 'illegal memory access', 'device-side assert', 'cudaerrormemoryallocation', 'out of memory (cuda', 'cuda out of memory')):
        return 'cuda_xid_or_nvrm'
    if any(k in combined for k in ('segfault', 'segmentation fault', 'sigsegv', 'sigabrt', 'sigbus', 'ggml_assert', 'assertion `', 'assertion failed')):
        return 'segfault'
    if 'out of memory' in sl or 'std::bad_alloc' in sl:
        return 'oom_killer'
    return 'unknown'


def _run_cmd_capture(argv, timeout=5.0):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or '') + (('\n' + p.stderr) if p.stderr else '')
        return out.strip()
    except Exception:
        return ''


def _read_tail_lines(path, max_lines=80, max_bytes=32768):
    try:
        with open(path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            sz = f.tell()
            f.seek(max(0, sz - max_bytes), os.SEEK_SET)
            raw = f.read().decode('utf-8', 'replace')
        lines = raw.splitlines()
        return '\n'.join(lines[-max_lines:])
    except OSError:
        return ''


def _read_meminfo_summary(meminfo_path='/proc/meminfo'):
    want = ('MemTotal', 'MemFree', 'MemAvailable', 'Buffers', 'Cached', 'Shmem', 'Mlocked', 'SwapTotal', 'SwapFree')
    out = {}
    try:
        with open(meminfo_path, 'r', encoding='utf-8') as f:
            for ln in f:
                if ':' not in ln:
                    continue
                k, _, v = ln.partition(':')
                k = k.strip()
                if k in want:
                    parts = v.strip().split()
                    if parts and parts[0].isdigit():
                        out[k] = round(int(parts[0]) / (1024.0 * 1024.0), 2)  # GiB
    except OSError:
        pass
    return out


def collect_crash_report(
    res_dir='/content/res',
    crash_id=1,
    boot_t0=0.0,
    last_server_pid=None,
    cmd_runner=None,
    meminfo_path='/proc/meminfo',
):
    """Capture a redacted, size-bounded crash diagnostic bundle BEFORE unassign."""
    runner = cmd_runner or _run_cmd_capture
    now = time.time()
    at_str = datetime.datetime.now(_BJ_TZ).strftime('%Y-%m-%d %H:%M:%S')

    srv_log_path = os.path.join(res_dir, 'server.log')
    server_tail = redact_text(_read_tail_lines(srv_log_path, max_lines=80, max_bytes=24576))
    if os.path.isfile(srv_log_path):
        try:
            shutil.copy2(srv_log_path, os.path.join(res_dir, 'server.crash.%d.log' % int(crash_id)))
        except OSError:
            pass

    dmesg_raw = runner(['dmesg', '-T'], 5.0) or runner(['dmesg'], 5.0)
    dmesg_lines = [redact_text(l) for l in (dmesg_raw or '').splitlines() if l.strip()]
    dmesg_hits = [l for l in dmesg_lines if _DMESG_MATCH_RE.search(l)][-40:]
    dmesg_tail = dmesg_lines[-20:]

    free_out = redact_text(runner(['free', '-m'], 4.0))
    df_out = redact_text(runner(['df', '-h', '/mnt/ram', '/content'], 4.0))
    gpu_out = redact_text(
        runner(['nvidia-smi', '--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,pstate', '--format=csv'], 4.0)
    )
    gpu_apps = redact_text(
        runner(['nvidia-smi', '--query-compute-apps=pid,process_name,used_memory', '--format=csv'], 4.0)
    )
    meminfo_gib = _read_meminfo_summary(meminfo_path)
    activity = _read_json(os.path.join(res_dir, 'activity.json'))
    timeline_tail = redact_text(_read_tail_lines(os.path.join(res_dir, 'timeline.txt'), max_lines=25, max_bytes=8192))

    cause = classify_crash_cause('\n'.join(dmesg_hits + dmesg_tail), server_tail)
    report = {
        'crash_id': int(crash_id),
        'at': at_str,
        'ts': round(now, 2),
        'boot_uptime_s': round(max(0.0, now - float(boot_t0 or now)), 1),
        'last_server_pid': int(last_server_pid) if last_server_pid else None,
        'classified_cause': cause,
        'meminfo_gib': meminfo_gib,
        'free_m': free_out[:2000],
        'df_h': df_out[:2000],
        'gpu_smi': gpu_out[:2000],
        'gpu_apps': gpu_apps[:2000],
        'activity': activity if isinstance(activity, dict) else {},
        'dmesg_hits': dmesg_hits,
        'dmesg_tail': dmesg_tail,
        'server_log_tail': server_tail[-16000:],
        'timeline_tail': timeline_tail[-4000:],
    }

    # Enforce strict size ceiling <= MAX_CRASH_REPORT_BYTES
    encoded = json.dumps(report, ensure_ascii=False).encode('utf-8')
    if len(encoded) > MAX_CRASH_REPORT_BYTES:
        report['server_log_tail'] = report['server_log_tail'][-6000:]
        report['dmesg_hits'] = report['dmesg_hits'][-20:]
        report['dmesg_tail'] = report['dmesg_tail'][-10:]
        report['timeline_tail'] = report['timeline_tail'][-1500:]

    _write_json_atomic(os.path.join(res_dir, 'crash_report.json'), report)
    txt_lines = [
        '=== DeepSeek-Colab VM Crash Report #%d (%s) ===' % (int(crash_id), at_str),
        'classified_cause: %s | uptime: %.1fs | last_pid: %s' % (
            cause, report['boot_uptime_s'], report['last_server_pid']
        ),
        'meminfo_gib: %s' % json.dumps(meminfo_gib, ensure_ascii=False),
        '--- free -m ---',
        report['free_m'],
        '--- df -h ---',
        report['df_h'],
        '--- nvidia-smi ---',
        report['gpu_smi'],
        '--- dmesg_hits (%d) ---' % len(report['dmesg_hits']),
        '\n'.join(report['dmesg_hits']),
        '--- server.log tail ---',
        report['server_log_tail'],
    ]
    try:
        tmp_txt = os.path.join(res_dir, 'crash_report.txt.%d.tmp' % os.getpid())
        with open(tmp_txt, 'w', encoding='utf-8') as f:
            f.write('\n'.join(txt_lines) + '\n')
        os.replace(tmp_txt, os.path.join(res_dir, 'crash_report.txt'))
    except OSError:
        pass
    _log_timeline(res_dir, 'crash_report #%d captured (cause=%s)' % (int(crash_id), cause))
    return report


def evaluate_triggers(
    now,
    boot_t0,
    idle_min,
    max_hours,
    heartbeat_timeout_s,
    grace_s,
    ready_exists,
    activity,
    heartbeat_mtime,
    vm_tunnel_alive,
    server_alive,
    crash_count,
):
    """Pure decision function (easily unit-tested). Returns (reason_or_None, new_crash_count)."""
    if now - boot_t0 > max_hours * 3600.0 + grace_s:
        return 'hard_cap', crash_count

    inflight = int((activity or {}).get('inflight', 0) or 0)
    last_active = float((activity or {}).get('last_active_ts') or boot_t0)

    if ready_exists:
        if server_alive:
            crash_count = 0
        else:
            crash_count += 1
            if crash_count >= 2:
                return 'server_crashed', crash_count

        if idle_min and idle_min > 0 and inflight == 0 and now - last_active > idle_min * 60.0 + grace_s:
            return 'vm_idle_timeout', crash_count

        if (
            heartbeat_timeout_s > 0
            and heartbeat_mtime is not None
            and not vm_tunnel_alive
            and inflight == 0
            and now - heartbeat_mtime > heartbeat_timeout_s
        ):
            return 'host_orphaned', crash_count

    return None, crash_count


def _log_timeline(res_dir, msg):
    try:
        t0 = float(os.environ.get('VM_BOOT_T0') or time.time())
        elapsed = max(0, int(time.time() - t0))
        ts_str = datetime.datetime.now(_BJ_TZ).strftime('%H:%M:%S')
        with open(os.path.join(res_dir, 'timeline.txt'), 'a', encoding='utf-8') as f:
            f.write('%ds %s VM_WATCHDOG: %s\n' % (elapsed, ts_str, msg))
    except OSError:
        pass


def wait_for_crash_report_grace(res_dir, crash_id, grace_s=20.0, poll_s=0.5, sleep_fn=None, now_fn=None):
    """Keep gate.py alive briefly before unassign so host can pull crash_report.json over SSH tunnel.

    Returns True if host acknowledged crash_id early via crash_report_acked, False if grace elapsed.
    """
    sleeper = sleep_fn or time.sleep
    clock = now_fn or time.monotonic
    capped = max(0.0, min(30.0, float(grace_s or 0.0)))
    if capped <= 0.0:
        return False
    ack_path = os.path.join(res_dir, 'crash_report_acked')
    deadline = clock() + capped
    while clock() < deadline:
        acked = _read_int(ack_path)
        if acked is not None and int(acked) >= int(crash_id):
            _log_timeline(res_dir, 'crash_report #%d acknowledged by host; proceeding to unassign' % int(crash_id))
            return True
        rem = deadline - clock()
        if rem <= 0:
            break
        sleeper(min(float(poll_s), rem))
    return False


def self_destruct(reason, res_dir='/content/res', secrets_dir='/content/secrets'):
    """Wipe secrets, stop serving processes, and ask Colab to terminate the runtime."""
    _log_timeline(res_dir, 'self_destruct triggered (%s)' % reason)
    print('vm_watchdog: self_destruct (%s)' % reason, flush=True)
    _write_json_atomic(os.path.join(res_dir, 'self_destruct.json'), {'reason': reason, 'at': time.time()})

    # 1. Wipe secrets immediately
    try:
        shutil.rmtree(secrets_dir, ignore_errors=True)
    except Exception:
        pass

    # 2. Terminate child daemons
    for pid_name in ('vm_tunnel.pid', 'gate.pid', 'server.pid'):
        pid = _read_int(os.path.join(res_dir, pid_name))
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass

    # 3. Attempt official Colab runtime unassign if available inside the VM environment
    if os.environ.get('VM_WATCHDOG_DRY_RUN') == '1':
        return
    try:
        from google.colab import runtime  # type: ignore
        runtime.unassign()
        return
    except Exception:
        pass
    try:
        import urllib.request
        req = urllib.request.Request('http://127.0.0.1:9000/api/shutdown', method='POST', data=b'')
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass
    try:
        os.kill(1, signal.SIGTERM)
    except OSError:
        pass


def load_runtime_overrides(res_dir, default_idle_min, default_max_hours):
    """Read optional live watchdog_overrides.json pushed by the host console."""
    data = _read_json(os.path.join(res_dir, 'watchdog_overrides.json'))
    idle_min = float(default_idle_min)
    max_hours = float(default_max_hours)
    if isinstance(data, dict):
        if data.get('idle_min') is not None:
            try:
                val = float(data['idle_min'])
                if val >= 0:
                    idle_min = val
            except (TypeError, ValueError):
                pass
        if data.get('max_hours') is not None:
            try:
                val = float(data['max_hours'])
                if 1.0 <= val <= 24.0:
                    max_hours = val
            except (TypeError, ValueError):
                pass
    return idle_min, max_hours


def run_loop():
    res_dir = os.environ.get('VM_RES_DIR', '/content/res')
    secrets_dir = os.environ.get('VM_SECRETS_DIR', '/content/secrets')
    idle_min = float(os.environ.get('IDLE_MIN', '10'))
    max_hours = float(os.environ.get('MAX_HOURS', '6'))
    hb_timeout = float(os.environ.get('HOST_HEARTBEAT_TIMEOUT_S', '900'))
    grace_s = float(os.environ.get('VM_WATCHDOG_GRACE_S', '180'))
    poll_s = float(os.environ.get('VM_WATCHDOG_POLL_S', '15'))
    report_grace_s = max(0.0, min(30.0, float(os.environ.get('VM_CRASH_REPORT_GRACE_S', '20'))))
    boot_t0 = float(os.environ.get('VM_BOOT_T0') or time.time())
    crash_count = 0

    print(
        'vm_watchdog armed: idle=%.1fm(+%.0fs) max=%.2fh hb_timeout=%.0fs report_grace=%.0fs' % (
            idle_min, grace_s, max_hours, hb_timeout, report_grace_s
        ),
        flush=True,
    )
    while True:
        idle_min, max_hours = load_runtime_overrides(res_dir, idle_min, max_hours)
        now = time.time()
        ready_exists = os.path.exists(os.path.join(res_dir, 'READY'))
        activity = _read_json(os.path.join(res_dir, 'activity.json'))
        hb_path = os.path.join(res_dir, 'host_heartbeat')
        try:
            hb_mtime = os.path.getmtime(hb_path)
        except OSError:
            hb_mtime = None
        tunnel_pid = _read_int(os.path.join(res_dir, 'vm_tunnel.pid'))
        server_pid = _read_int(os.path.join(res_dir, 'server.pid'))
        reason, crash_count = evaluate_triggers(
            now=now,
            boot_t0=boot_t0,
            idle_min=idle_min,
            max_hours=max_hours,
            heartbeat_timeout_s=hb_timeout,
            grace_s=grace_s,
            ready_exists=ready_exists,
            activity=activity,
            heartbeat_mtime=hb_mtime,
            vm_tunnel_alive=_pid_alive(tunnel_pid),
            server_alive=_pid_alive(server_pid),
            crash_count=crash_count,
        )
        if reason == 'server_crashed':
            collect_crash_report(
                res_dir=res_dir,
                crash_id=1,
                boot_t0=boot_t0,
                last_server_pid=server_pid,
            )
            wait_for_crash_report_grace(res_dir, 1, grace_s=report_grace_s)
            self_destruct('server_crashed', res_dir=res_dir, secrets_dir=secrets_dir)
            return

        if reason:
            self_destruct(reason, res_dir=res_dir, secrets_dir=secrets_dir)
            return
        time.sleep(poll_s)


if __name__ == '__main__':
    run_loop()
