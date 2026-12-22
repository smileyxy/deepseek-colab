"""Multi-layer watchdog helpers: activity fusion, orphan session detection, and heartbeat gating."""
import json
import re
import time


def parse_colab_sessions_output(out_text):
    """Parse `colab sessions` output into list of {'name': str, 'raw': str, 'orphan': bool}."""
    sessions = []
    for line in (out_text or '').splitlines():
        s = line.strip()
        if not s:
            continue
        m = re.search(r'\[([^\]]+)\]', s)
        if not m:
            continue
        name = m.group(1).strip()
        if name.lower() in ('info', 'warn', 'error', 'colab'):
            continue
        sessions.append({'name': name, 'raw': s, 'orphan': name == '?'})
    return sessions


def find_orphan_sessions(sessions_output, managed_session_name):
    """Return active Colab sessions that do not match the managed session name."""
    found = parse_colab_sessions_output(sessions_output)
    return [item for item in found if item['name'] != managed_session_name]


def parse_vm_activity(raw_text):
    """Extract activity.json dict printed by vmx('cat /content/res/activity.json')."""
    if not raw_text:
        return {}
    start = raw_text.find('{')
    end = raw_text.rfind('}')
    if start < 0 or end <= start:
        return {}
    try:
        obj = json.loads(raw_text[start:end + 1])
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def effective_idle_seconds(now, local_last_activity, vm_activity=None):
    """Merge local gateway activity and VM-direct tunnel activity timestamps."""
    latest = float(local_last_activity or 0.0)
    if vm_activity and vm_activity.get('last_active_ts'):
        latest = max(latest, float(vm_activity['last_active_ts']))
    if latest <= 0:
        return 0.0
    return max(0.0, float(now) - latest)


def should_send_host_heartbeat(now, last_heartbeat_ts, idle_s, idle_min, interval_s=600.0):
    """Send kernel/VM heartbeat inside the active window, or continuously when idle stop is disabled (idle_min <= 0)."""
    if float(idle_min) > 0 and idle_s >= float(idle_min) * 60.0:
        return False
    return (float(now) - float(last_heartbeat_ts or 0.0)) >= float(interval_s)
