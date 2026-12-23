"""Autonomous in-VM dead-man's switch for Colab G4 instances.

Runs detached on the VM after gate opens. Even if the user's Windows PC crashes, sleeps,
or loses internet, this watchdog wipes /content/secrets, terminates llama-server/cloudflared,
and requests Colab runtime unassign/shutdown when any safety trigger fires:
  1. hard_cap:        total runtime exceeds MAX_HOURS * 3600 + grace
  2. vm_idle_timeout: inflight == 0 and idle exceeds IDLE_MIN * 60 + grace
  3. host_orphaned:   host_heartbeat stale > HOST_HEARTBEAT_TIMEOUT_S and no live VM tunnel
  4. server_crashed:  after READY, llama-server PID missing for 2 consecutive checks
"""
import datetime
import json
import os
import shutil
import signal
import sys
import time


def _read_json(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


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


_BJ_TZ = datetime.timezone(datetime.timedelta(hours=8))


def _log_timeline(res_dir, msg):
    try:
        t0 = float(os.environ.get('VM_BOOT_T0') or time.time())
        elapsed = max(0, int(time.time() - t0))
        ts_str = datetime.datetime.now(_BJ_TZ).strftime('%H:%M:%S')
        with open(os.path.join(res_dir, 'timeline.txt'), 'a', encoding='utf-8') as f:
            f.write('%ds %s VM_WATCHDOG: %s\n' % (elapsed, ts_str, msg))
    except OSError:
        pass


def self_destruct(reason, res_dir='/content/res', secrets_dir='/content/secrets'):
    """Wipe secrets, stop serving processes, and ask Colab to terminate the runtime."""
    _log_timeline(res_dir, 'self_destruct triggered (%s)' % reason)
    print('vm_watchdog: self_destruct (%s)' % reason, flush=True)
    try:
        with open(os.path.join(res_dir, 'self_destruct.json'), 'w', encoding='utf-8') as f:
            json.dump({'reason': reason, 'at': time.time()}, f)
    except OSError:
        pass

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
    boot_t0 = float(os.environ.get('VM_BOOT_T0') or time.time())
    crash_count = 0

    print(
        'vm_watchdog armed: idle=%.1fm(+%.0fs) max=%.2fh hb_timeout=%.0fs' % (idle_min, grace_s, max_hours, hb_timeout),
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
        if reason:
            self_destruct(reason, res_dir=res_dir, secrets_dir=secrets_dir)
            return
        time.sleep(poll_s)


if __name__ == '__main__':
    run_loop()
